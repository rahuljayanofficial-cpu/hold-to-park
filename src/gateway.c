/* htp-gateway: the network-facing app gateway. It runs at low priority, holds no key, and can only
 * pass nonces to the phone and tokens to the verifier. Whatever it does or fails to do (delay, drop,
 * flood, crash), it can only take motion away: it cannot mint a grant.
 * HTTP/1.1 on one port: GET /c -> a fresh nonce, POST /t "seq,id,machex" -> the verifier's verdict.
 * Copyright (c) 2026 the Hold to Park authors. MIT licence, see LICENSE. */
#include "htp.h"
#include <ctype.h>
#include <signal.h>
#include <strings.h>
#include <sys/time.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>

#define MAX_CONNS 32
#define BUF       4096

static int g_ver = -1;
static _Atomic int g_conns, g_delay_ms;
static char *g_page;
static size_t g_page_len;
static const htp_car_pub_t *g_car;
static const htp_sup_pub_t *g_sup;
static const htp_ver_pub_t *g_vpub;

/* fault injection for the test bench: HTP_GW_DIR/fault holds "delay N" (ms) or nothing */
static void *fault_main(void *arg)
{
    (void)arg;
    int last = 0;
    for (;;) {
        int d = 0;
        FILE *f = fopen(HTP_GW_DIR "/fault", "r");
        if (f) {
            if (fscanf(f, "delay %d", &d) != 1)
                d = 0;
            fclose(f);
        }
        if (d != last) {
            printf("fault: token delay now %d ms\n", d);
            fflush(stdout);
            last = d;
        }
        atomic_store(&g_delay_ms, d);
        usleep(200000);
    }
    return NULL;
}

static int state_json(char *out, size_t n)
{
    static const char *names[] = {"IDLE", "CREEP", "LATCHED", "PARKED", "BLOCKED"};
    htp_car_pub_t c;
    htp_sup_pub_t s;
    htp_ver_pub_t v;
    if (!g_car)
        g_car = htp_shm(HTP_SHM_CAR, sizeof c, 0);
    if (!g_sup)
        g_sup = htp_shm(HTP_SHM_SUP, sizeof s, 0);
    if (!g_vpub)
        g_vpub = htp_shm(HTP_SHM_VER, sizeof v, 0);
    if (!g_car || !g_sup || !g_vpub || htp_pub_read(g_car, &c, sizeof c) || htp_pub_read(g_sup, &s, sizeof s) ||
        htp_pub_read(g_vpub, &v, sizeof v))
        return -1;
    s.event[sizeof s.event - 1] = 0;
    for (char *p = s.event; *p; p++)
        if (*p == '"' || *p == '\\' || (unsigned char)*p < 32)
            *p = ' ';
    return snprintf(out, n,
                    "{\"x\":%d,\"v\":%d,\"gap\":%d,\"box\":%d,\"car_flags\":%u,\"state\":\"%s\",\"grant_left\":%d,"
                    "\"grants\":%u,\"brakes\":%u,\"stops\":%u,\"margin\":%.1f,\"brake_to_stop\":%.1f,"
                    "\"stop_dist\":%d,\"event\":\"%s\",\"granted\":%u,\"forged\":%u,\"replay\":%u,"
                    "\"out_of_order\":%u,\"stale\":%u,\"unknown\":%u,\"malformed\":%u,\"park_mm\":%d,"
                    "\"wall_mm\":%d,\"delay\":%d}",
                    c.x_mm, c.v_mms, c.gap_mm, c.box_mm, c.flags,
                    s.state >= 0 && s.state < 5 ? names[s.state] : "?", s.grant_left_ms, s.grants, s.brakes,
                    s.stops, s.last_margin_ms, s.last_brake_to_stop_ms, s.last_stop_dist_mm, s.event,
                    v.count[HTP_V_GRANTED], v.count[HTP_V_FORGED], v.count[HTP_V_REPLAY], v.count[HTP_V_ORDER],
                    v.count[HTP_V_STALE], v.count[HTP_V_UNKNOWN], v.count[HTP_V_MALFORMED], HTP_PARK_MM,
                    HTP_WALL_MM, atomic_load(&g_delay_ms));
}

static const char *find(const char *hay, size_t n, const char *needle)
{
    size_t k = strlen(needle);
    for (size_t i = 0; i + k <= n; i++)
        if (memcmp(hay + i, needle, k) == 0)
            return hay + i;
    return NULL;
}

static int send_all(int fd, const char *b, size_t n)
{
    while (n) {
        ssize_t w = send(fd, b, n, 0);
        if (w <= 0)
            return -1;
        b += w;
        n -= (size_t)w;
    }
    return 0;
}

static int respond(int fd, int code, const char *ctype, const char *body, size_t blen)
{
    char h[320];
    int n = snprintf(h, sizeof h,
                     "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nCache-Control: no-store\r\n"
                     "Access-Control-Allow-Origin: *\r\nConnection: keep-alive\r\n\r\n",
                     code, code == 200 ? "OK" : code == 404 ? "Not Found" : code == 400 ? "Bad Request" : "Unavailable",
                     ctype, blen);
    char *all = malloc((size_t)n + blen);
    if (!all)
        return -1;
    memcpy(all, h, (size_t)n);
    memcpy(all + n, body, blen);
    int r = send_all(fd, all, (size_t)n + blen);
    free(all);
    return r;
}

static int json(int fd, int code, const char *body) { return respond(fd, code, "application/json", body, strlen(body)); }

static int handle(int fd, const char *method, const char *path, const char *body)
{
    char out[256];
    if (!strcmp(method, "GET") && !strcmp(path, "/c")) {
        htp_nonce_req_t q = {HTP_MSG_NONCE, 0};
        htp_nonce_rep_t r;
        char hex[2 * HTP_NONCE_LEN + 1];
        if (MsgSend(g_ver, &q, sizeof q, &r, sizeof r) == -1)
            return json(fd, 503, "{\"error\":\"verifier unreachable\"}");
        for (int i = 0; i < HTP_NONCE_LEN; i++)
            snprintf(hex + 2 * i, 3, "%02x", r.nonce[i]);
        snprintf(out, sizeof out, "{\"id\":%u,\"nonce\":\"%s\"}", r.id, hex);
        return json(fd, 200, out);
    }
    if (!strcmp(method, "POST") && !strcmp(path, "/t")) {
        unsigned long long seq;
        unsigned id;
        char machex[72];
        htp_token_t t;
        htp_token_rep_t r;
        memset(&t, 0, sizeof t);
        if (sscanf(body, "%llu,%u,%70s", &seq, &id, machex) != 3 || strlen(machex) != 2 * HTP_MAC_LEN)
            return json(fd, 400, "{\"ok\":0,\"why\":\"malformed\"}");
        for (int i = 0; i < HTP_MAC_LEN; i++) {
            unsigned b;
            if (sscanf(machex + 2 * i, "%2x", &b) != 1)
                return json(fd, 400, "{\"ok\":0,\"why\":\"malformed\"}");
            t.mac[i] = (uint8_t)b;
        }
        t.type = HTP_MSG_TOKEN;
        t.nonce_id = id;
        t.seq = seq;
        int d = atomic_load(&g_delay_ms);
        if (d > 0) /* test bench: a sluggish or malicious gateway holding tokens back */
            usleep((useconds_t)d * 1000);
        if (MsgSend(g_ver, &t, sizeof t, &r, sizeof r) == -1)
            return json(fd, 503, "{\"ok\":0,\"why\":\"verifier unreachable\"}");
        r.why[sizeof r.why - 1] = 0;
        snprintf(out, sizeof out, "{\"ok\":%d,\"why\":\"%s\"}", r.ok ? 1 : 0, r.why);
        return json(fd, 200, out);
    }
    if (!strcmp(method, "GET") && !strcmp(path, "/state")) {
        char st[1024];
        if (state_json(st, sizeof st) < 0)
            return json(fd, 503, "{\"error\":\"no state yet\"}");
        return json(fd, 200, st);
    }
    if (!strcmp(method, "GET") && (!strcmp(path, "/") || !strncmp(path, "/?", 2))) {
        if (g_page)
            return respond(fd, 200, "text/html; charset=utf-8", g_page, g_page_len);
        const char *s = "Hold to Park gateway: GET /c for a nonce, POST /t with seq,id,mac, GET /state\n";
        return respond(fd, 200, "text/plain", s, strlen(s));
    }
    return json(fd, 404, "{\"error\":\"not found\"}");
}

static void *conn_main(void *arg)
{
    int fd = (int)(intptr_t)arg;
    char buf[BUF + 1];
    size_t have = 0;
    for (;;) {
        const char *end;
        while (!(end = find(buf, have, "\r\n\r\n"))) {
            if (have >= BUF)
                goto out;
            ssize_t n = recv(fd, buf + have, BUF - have, 0);
            if (n <= 0)
                goto out;
            have += (size_t)n;
        }
        size_t hlen = (size_t)(end - buf) + 4, clen = 0;
        buf[have] = 0;
        char method[8], path[64];
        if (sscanf(buf, "%7s %63s", method, path) != 2)
            goto out;
        for (const char *p = buf; p < end; p++) {
            if (p[0] == '\n' && strncasecmp(p + 1, "Content-Length:", 15) == 0) {
                clen = strtoul(p + 16, NULL, 10);
                break;
            }
        }
        if (clen > 512 || hlen + clen > BUF)
            goto out;
        while (have < hlen + clen) {
            ssize_t n = recv(fd, buf + have, BUF - have, 0);
            if (n <= 0)
                goto out;
            have += (size_t)n;
        }
        char body[520];
        memcpy(body, buf + hlen, clen);
        body[clen] = 0;
        memmove(buf, buf + hlen + clen, have - hlen - clen);
        have -= hlen + clen;
        if (handle(fd, method, path, body) != 0)
            goto out;
    }
out:
    close(fd);
    atomic_fetch_sub(&g_conns, 1);
    return NULL;
}

int main(int argc, char **argv)
{
    int port = argc > 1 ? atoi(argv[1]) : 4140;
    signal(SIGPIPE, SIG_IGN);
    htp_prio(HTP_PRIO_GATEWAY);
    g_ver = htp_open_retry(HTP_NAME_VER, 100);
    if (g_ver == -1) {
        perror("name_open " HTP_NAME_VER);
        return 1;
    }
    int s = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (s == -1 || bind(s, (struct sockaddr *)&a, sizeof a) == -1 || listen(s, 16) == -1) {
        perror("gateway: socket");
        return 1;
    }
    FILE *pf = fopen(HTP_GW_DIR "/phone.html", "r");
    if (pf) {
        fseek(pf, 0, SEEK_END);
        long n = ftell(pf);
        fseek(pf, 0, SEEK_SET);
        g_page = n > 0 ? malloc((size_t)n) : NULL;
        if (g_page && fread(g_page, 1, (size_t)n, pf) == (size_t)n)
            g_page_len = (size_t)n;
        else
            g_page = NULL;
        fclose(pf);
    }
    pthread_t fth;
    pthread_create(&fth, NULL, fault_main, NULL);
    printf("gateway listening on port %d, priority %d, uid %d, page %zu bytes\n", port, HTP_PRIO_GATEWAY,
           (int)getuid(), g_page_len);
    fflush(stdout);
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    for (;;) {
        int c = accept(s, NULL, NULL);
        if (c == -1)
            continue;
        if (atomic_load(&g_conns) >= MAX_CONNS) {
            close(c);
            continue;
        }
        setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        struct timeval tv = {10, 0};
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        atomic_fetch_add(&g_conns, 1);
        pthread_t th;
        if (pthread_create(&th, &at, conn_main, (void *)(intptr_t)c) != 0) {
            atomic_fetch_sub(&g_conns, 1);
            close(c);
        }
    }
    return 0;
}
