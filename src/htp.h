/* Hold to Park: shared rules, message formats and small helpers.
 * Copyright (c) 2026 the Hold to Park authors. MIT licence, see LICENSE. */
#ifndef HTP_H
#define HTP_H

#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/dispatch.h>
#include <sys/iomsg.h>
#include <sys/neutrino.h>

/* ---- the rules ---- */
#define HTP_GRANT_MS        300u /* a valid token grants motion until its nonce's issue time + 300 ms */
#define HTP_BRAKE_LEAD_MS    10u /* the brake command leaves 10 ms before the grant ends */
#define HTP_GRACE_MS         50u /* a lapse bridged by a valid token within 50 ms does not latch a full stop */
#define HTP_SUP_TICK_MS      20u /* supervisor control period */
#define HTP_CAR_TICK_MS      10u /* car physics period */
#define HTP_CMD_TIMEOUT_MS   60u /* the car brakes by itself when commands stop for this long */
#define HTP_NONCE_SLOTS      16
#define HTP_NONCE_LEN        16
#define HTP_MAC_LEN          32
#define HTP_KEY_LEN          32
#define HTP_MS               1000000ull

/* ---- the car: a straight creep into a garage ---- */
#define HTP_CREEP_MMS       500 /* creep speed, mm/s (1.8 km/h) */
#define HTP_ACCEL_MMS2      500 /* creep acceleration, mm/s^2 */
#define HTP_BRAKE_MMS2     3000 /* braking deceleration, mm/s^2 */
#define HTP_PARK_MM        5000 /* the parking spot, mm from the start line */
#define HTP_WALL_MM        5600 /* the garage wall */
#define HTP_STOP_GAP_MM     300 /* brake for anything nearer than this */

/* ---- priorities (SCHED_FIFO) ---- */
#define HTP_PRIO_CAR        60
#define HTP_PRIO_SUP        50
#define HTP_PRIO_SUP_GRANT  40
#define HTP_PRIO_VER        30
#define HTP_PRIO_GATEWAY    10
#define HTP_PRIO_LOG         5

#define HTP_NAME_CAR "htp_car"
#define HTP_NAME_SUP "htp_supervisor"
#define HTP_NAME_VER "htp_verifier"
#define HTP_DIR      "/tmp/htp"

/* ---- messages (types above the QNX I/O message range) ---- */
enum {
    HTP_MSG_CAR_CMD = _IO_MAX + 0x101,
    HTP_MSG_GRANT,
    HTP_MSG_NONCE,
    HTP_MSG_TOKEN,
};
enum { HTP_MODE_BRAKE = 0, HTP_MODE_CREEP = 1 };

typedef struct { uint16_t type, mode; uint32_t target_mms; } htp_car_cmd_t;
typedef struct { int32_t x_mm, v_mms, gap_mm; uint32_t flags; } htp_car_state_t;
#define HTP_CAR_F_CMD_TIMEOUT 1u
#define HTP_CAR_F_SUP_LOST    2u
#define HTP_CAR_F_WALL        4u

typedef struct { uint16_t type, pad; uint32_t nonce_id; uint64_t seq, issue_ns, verify_ns; } htp_grant_t;
typedef struct { uint16_t type, pad; } htp_nonce_req_t;
typedef struct { uint32_t id; uint8_t nonce[HTP_NONCE_LEN]; } htp_nonce_rep_t;
typedef struct { uint16_t type, pad; uint32_t nonce_id; uint64_t seq; uint8_t mac[HTP_MAC_LEN]; } htp_token_t;
typedef struct { int32_t ok; char why[28]; } htp_token_rep_t;

/* ---- time and priority ---- */
static inline uint64_t htp_now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static inline double htp_ms(uint64_t ns) { return (double)ns / 1e6; }

static inline int htp_prio(int prio)
{
    struct sched_param sp;
    memset(&sp, 0, sizeof sp);
    sp.sched_priority = prio;
    return pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);
}

static inline struct itimerspec htp_its(uint64_t first_ns, uint64_t period_ns)
{
    struct itimerspec its;
    its.it_value.tv_sec = (time_t)(first_ns / 1000000000ull);
    its.it_value.tv_nsec = (long)(first_ns % 1000000000ull);
    its.it_interval.tv_sec = (time_t)(period_ns / 1000000000ull);
    its.it_interval.tv_nsec = (long)(period_ns % 1000000000ull);
    return its;
}

/* Is the process 'pid' running the program called 'name'? (/proc/<pid>/exefile) */
static inline int htp_exe_is(pid_t pid, const char *name)
{
    char p[64], buf[256];
    snprintf(p, sizeof p, "/proc/%d/exefile", (int)pid);
    FILE *f = fopen(p, "r");
    if (!f)
        return 0;
    size_t n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = 0;
    char *nl = strchr(buf, '\n');
    if (nl)
        *nl = 0;
    char *b = strrchr(buf, '/');
    return strcmp(b ? b + 1 : buf, name) == 0;
}

/* ---- logging: a preallocated ring per producing thread, written out by a low-priority thread,
 * so a time-critical thread never waits on a file or a terminal ---- */
#define HTP_LOG_SLOTS 1024
#define HTP_LOG_LINE  208
typedef struct {
    char line[HTP_LOG_SLOTS][HTP_LOG_LINE];
    _Atomic unsigned head, tail, dropped;
} htp_ring_t;

typedef struct {
    htp_ring_t *rings[4];
    int n;
    FILE *f;
} htp_logger_t;

static inline void htp_log(htp_ring_t *r, const char *fmt, ...)
{
    unsigned h = atomic_load_explicit(&r->head, memory_order_relaxed);
    unsigned t = atomic_load_explicit(&r->tail, memory_order_acquire);
    if (h - t >= HTP_LOG_SLOTS) {
        atomic_fetch_add(&r->dropped, 1);
        return;
    }
    char *s = r->line[h % HTP_LOG_SLOTS];
    int n = snprintf(s, HTP_LOG_LINE, "%.3f ", htp_ms(htp_now_ns()));
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(s + n, (size_t)(HTP_LOG_LINE - n), fmt, ap);
    va_end(ap);
    atomic_store_explicit(&r->head, h + 1, memory_order_release);
}

static inline void htp_drain(htp_ring_t *r, FILE *f)
{
    unsigned t = atomic_load_explicit(&r->tail, memory_order_relaxed);
    unsigned h = atomic_load_explicit(&r->head, memory_order_acquire);
    for (; t != h; t++) {
        fputs(r->line[t % HTP_LOG_SLOTS], f);
        fputc('\n', f);
    }
    atomic_store_explicit(&r->tail, t, memory_order_release);
}

static inline void *htp_logger_main(void *arg)
{
    htp_logger_t *lg = arg;
    struct timespec ts = {0, 50000000};
    htp_prio(HTP_PRIO_LOG);
    for (;;) {
        for (int i = 0; i < lg->n; i++)
            htp_drain(lg->rings[i], lg->f);
        fflush(lg->f);
        nanosleep(&ts, NULL);
    }
    return NULL;
}

static inline int htp_logger_start(htp_logger_t *lg, const char *path)
{
    pthread_t th;
    pthread_attr_t a;
    lg->f = fopen(path, "w");
    if (!lg->f)
        return -1;
    pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    return pthread_create(&th, &a, htp_logger_main, lg);
}

/* name_open() with retries, for start-up order */
static inline int htp_open_retry(const char *name, int tries)
{
    for (int i = 0; i < tries; i++) {
        int coid = name_open(name, 0);
        if (coid != -1)
            return coid;
        usleep(100000);
    }
    return -1;
}

#endif
