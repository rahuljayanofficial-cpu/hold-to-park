/* htp-supervisor: the safety function.
 * The car may creep only inside a grant: a verified hold-token grants motion until 300 ms after the car
 * issued the nonce that token answers. The control thread brakes the moment a grant runs out, for
 * anything in the way, and at the parking spot. It waits on a private channel that only its own timers
 * and its own grant thread can reach, so nothing outside this process can delay or wake it.
 * Copyright (c) 2026 the Hold to Park authors. MIT licence, see LICENSE. */
#include "htp.h"

enum { P_TICK = _PULSE_CODE_MINAVAIL, P_EXPIRE, P_GRANT };
enum { S_IDLE, S_CREEP, S_LAPSED, S_LATCHED, S_PARKED, S_BLOCKED };
static const char *state_name[] = {"IDLE", "CREEP", "LAPSED", "LATCHED", "PARKED", "BLOCKED"};

static _Atomic uint64_t g_grant_end;  /* CLOCK_MONOTONIC ns; motion allowed until (g_grant_end - lead) */
static _Atomic uint64_t g_last_issue, g_last_arrival, g_last_seq;
static _Atomic unsigned g_grants;
static int g_ctl_coid = -1;
static timer_t g_expire;
static htp_ring_t g_ring_ctl, g_ring_grant;
static htp_logger_t g_lg;

typedef union {
    uint16_t type;
    struct _pulse pulse;
    htp_grant_t g;
    char raw[64];
} grant_msg_t;

/* The grant thread: receives grants from the verifier, at the verifier's priority (QNX priority
 * inheritance), and only ever moves the grant's end and re-arms the expiry timer. */
static void *grant_main(void *arg)
{
    (void)arg;
    htp_prio(HTP_PRIO_SUP_GRANT);
    name_attach_t *att = name_attach(NULL, HTP_NAME_SUP, 0);
    if (!att) {
        htp_log(&g_ring_grant, "FATAL name_attach errno=%d", errno);
        return NULL;
    }
    int ver_scoid = -1;
    for (;;) {
        grant_msg_t m;
        struct _msg_info info;
        int rcvid = MsgReceive(att->chid, &m, sizeof m, &info);
        if (rcvid == -1)
            continue;
        if (rcvid == 0) {
            if (m.pulse.code == _PULSE_CODE_DISCONNECT) {
                if (m.pulse.scoid == ver_scoid) {
                    ver_scoid = -1;
                    htp_log(&g_ring_grant, "VERIFIER gone");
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
        if (m.type != HTP_MSG_GRANT || info.msglen < (ssize_t)sizeof(htp_grant_t)) {
            MsgError(rcvid, EINVAL);
            continue;
        }
        /* only the verifier may grant: the first htp-verifier to connect */
        if (ver_scoid == -1 && htp_exe_is(info.pid, "htp-verifier")) {
            ver_scoid = info.scoid;
            htp_log(&g_ring_grant, "VERIFIER attached pid=%d", info.pid);
        }
        if (info.scoid != ver_scoid) {
            htp_log(&g_ring_grant, "REFUSED grant from pid=%d", info.pid);
            MsgError(rcvid, EPERM);
            continue;
        }
        uint64_t now = htp_now_ns();
        uint64_t end = m.g.issue_ns + HTP_GRANT_MS * HTP_MS;
        if (end > now + HTP_GRANT_MS * HTP_MS) /* never more than 300 ms ahead, whatever the message says */
            end = now + HTP_GRANT_MS * HTP_MS;
        uint64_t old = atomic_load(&g_grant_end);
        if (end > old && end > now + HTP_BRAKE_LEAD_MS * HTP_MS) {
            atomic_store(&g_last_issue, m.g.issue_ns);
            atomic_store(&g_last_arrival, now);
            atomic_store(&g_last_seq, m.g.seq);
            atomic_store(&g_grant_end, end);
            atomic_fetch_add(&g_grants, 1);
            struct itimerspec its = htp_its(end - HTP_BRAKE_LEAD_MS * HTP_MS, 0);
            timer_settime(g_expire, TIMER_ABSTIME, &its, NULL);
            MsgSendPulse(g_ctl_coid, HTP_PRIO_SUP, P_GRANT, 0);
            htp_log(&g_ring_grant, "GRANT seq=%llu nonce_age_ms=%.1f grant_left_ms=%.1f",
                    (unsigned long long)m.g.seq, htp_ms(now - m.g.issue_ns), htp_ms(end - now));
        } else {
            htp_log(&g_ring_grant, "GRANT-IGNORED seq=%llu (adds no time)", (unsigned long long)m.g.seq);
        }
        MsgReply(rcvid, EOK, NULL, 0);
    }
    return NULL;
}

static int send_cmd(int car, int mode, htp_car_state_t *st)
{
    htp_car_cmd_t c = {HTP_MSG_CAR_CMD, (uint16_t)mode, mode == HTP_MODE_CREEP ? HTP_CREEP_MMS : 0};
    return MsgSend(car, &c, sizeof c, st, sizeof *st) == -1 ? -1 : 0;
}

int main(void)
{
    g_lg.rings[0] = &g_ring_ctl;
    g_lg.rings[1] = &g_ring_grant;
    g_lg.n = 2;
    if (htp_logger_start(&g_lg, HTP_DIR "/supervisor.log") != 0) {
        perror("log");
        return 1;
    }
    /* the control channel is private: no other process can connect to it */
    int chid = ChannelCreate(_NTO_CHF_PRIVATE);
    g_ctl_coid = chid == -1 ? -1 : ConnectAttach(0, 0, chid, _NTO_SIDE_CHANNEL, 0);
    struct sigevent ev_tick, ev_exp;
    SIGEV_PULSE_INIT(&ev_tick, g_ctl_coid, HTP_PRIO_SUP, P_TICK, 0);
    SIGEV_PULSE_INIT(&ev_exp, g_ctl_coid, HTP_PRIO_SUP, P_EXPIRE, 0);
    timer_t tick;
    if (g_ctl_coid == -1 || timer_create(CLOCK_MONOTONIC, &ev_tick, &tick) == -1 ||
        timer_create(CLOCK_MONOTONIC, &ev_exp, &g_expire) == -1) {
        perror("control channel/timers");
        return 1;
    }
    int car = htp_open_retry(HTP_NAME_CAR, 50);
    if (car == -1) {
        perror("name_open " HTP_NAME_CAR);
        return 1;
    }
    if (htp_prio(HTP_PRIO_SUP) != 0)
        fprintf(stderr, "supervisor: could not set priority %d\n", HTP_PRIO_SUP);
    pthread_t th;
    pthread_create(&th, NULL, grant_main, NULL);

    htp_car_state_t car_st = {0, 0, HTP_WALL_MM, 0};
    int state = S_IDLE, mode = HTP_MODE_BRAKE, car_ok = 1;
    uint64_t lapse_at = 0, brake_at = 0, brake_issue = 0, brake_arrival = 0;
    unsigned brakes = 0;
    send_cmd(car, HTP_MODE_BRAKE, &car_st);
    struct itimerspec its = htp_its(HTP_SUP_TICK_MS * HTP_MS, HTP_SUP_TICK_MS * HTP_MS);
    timer_settime(tick, 0, &its, NULL);
    htp_log(&g_ring_ctl, "SUPERVISOR up grant_ms=%u brake_lead_ms=%u grace_ms=%u tick_ms=%u prio=%d",
            HTP_GRANT_MS, HTP_BRAKE_LEAD_MS, HTP_GRACE_MS, HTP_SUP_TICK_MS, HTP_PRIO_SUP);

    for (;;) {
        struct _pulse p;
        if (MsgReceivePulse(chid, &p, sizeof p, NULL) == -1)
            continue;
        uint64_t now = htp_now_ns();
        uint64_t ge = atomic_load(&g_grant_end);
        int granted = ge > now + HTP_BRAKE_LEAD_MS * HTP_MS;
        int prev = state;

        /* 1. the grant ran out while creeping: brake now */
        if (state == S_CREEP && !granted) {
            state = S_LAPSED;
            lapse_at = brake_at = now;
            brake_issue = atomic_load(&g_last_issue);
            brake_arrival = atomic_load(&g_last_arrival);
            send_cmd(car, HTP_MODE_BRAKE, &car_st);
            mode = HTP_MODE_BRAKE;
            brakes++;
            htp_log(&g_ring_ctl,
                    "BRAKE reason=grant-expired n=%u last_seq=%llu issue_to_brake_ms=%.1f arrival_to_brake_ms=%.1f v_mms=%d x_mm=%d",
                    brakes, (unsigned long long)atomic_load(&g_last_seq), htp_ms(now - brake_issue),
                    htp_ms(now - brake_arrival), car_st.v_mms, car_st.x_mm);
        }
        /* 2. may the car move (again)? */
        if (granted && (state == S_IDLE || state == S_LAPSED || state == S_LATCHED)) {
            if (state == S_LAPSED && car_st.v_mms > 0) {
                state = S_CREEP;
                htp_log(&g_ring_ctl, "RESUME bridged_lapse_ms=%.1f", htp_ms(now - lapse_at));
            } else if (car_st.v_mms == 0) {
                state = S_CREEP;
                htp_log(&g_ring_ctl, "CREEP start x_mm=%d", car_st.x_mm);
            }
        }
        if (state == S_LAPSED && now - lapse_at > HTP_GRACE_MS * HTP_MS)
            state = S_LATCHED; /* no valid token within the grace: stand still before moving again */
        /* 3. the car's own limits, whatever the grants say */
        if (state == S_CREEP && car_st.gap_mm <= HTP_STOP_GAP_MM) {
            state = S_BLOCKED;
            brake_at = now;
            brake_arrival = atomic_load(&g_last_arrival);
            htp_log(&g_ring_ctl, "BRAKE reason=obstacle gap_mm=%d", car_st.gap_mm);
        }
        if (state == S_CREEP && car_st.x_mm >= HTP_PARK_MM) {
            state = S_PARKED;
            brake_at = now;
            brake_arrival = atomic_load(&g_last_arrival);
            htp_log(&g_ring_ctl, "BRAKE reason=parked x_mm=%d", car_st.x_mm);
        }
        /* 4. command the car on every tick (feeds its watchdog) and on every change */
        int want = state == S_CREEP ? HTP_MODE_CREEP : HTP_MODE_BRAKE;
        if (p.code == P_TICK || want != mode) {
            int was_moving = car_st.v_mms > 0;
            if (send_cmd(car, want, &car_st) != 0) {
                if (car_ok)
                    htp_log(&g_ring_ctl, "CAR unreachable errno=%d", errno);
                car_ok = 0;
            } else {
                car_ok = 1;
            }
            if (want != mode && want == HTP_MODE_CREEP)
                htp_log(&g_ring_ctl, "CMD CREEP grant_left_ms=%.1f", htp_ms(ge - now));
            mode = want;
            if (was_moving && car_st.v_mms == 0 && brake_at) {
                htp_log(&g_ring_ctl, "STOPPED n=%u brake_to_stop_ms=%.1f arrival_to_stop_ms=%.1f x_mm=%d",
                        brakes, htp_ms(htp_now_ns() - brake_at), htp_ms(htp_now_ns() - brake_arrival),
                        car_st.x_mm);
            }
        }
        if (state == S_LATCHED && car_st.v_mms == 0)
            state = S_IDLE;
        if (state != prev)
            htp_log(&g_ring_ctl, "STATE %s -> %s", state_name[prev], state_name[state]);
    }
    return 0;
}
