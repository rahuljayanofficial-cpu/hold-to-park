/* htp-verifier: issues nonces and checks hold-tokens (HMAC-SHA256 with the pairing key).
 * It holds the key; the network-facing gateway does not. A valid token becomes a grant for the
 * supervisor, anchored to the time this process issued the nonce the token answers, so a token that
 * was held back or delayed buys less motion, never more.
 * Copyright (c) 2026 the Hold to Park authors. MIT licence, see LICENSE. */
#include "htp.h"
#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

typedef struct {
    uint32_t id;
    uint8_t nonce[HTP_NONCE_LEN];
    uint64_t issue_ns;
    int used;
} slot_t;

static uint8_t g_key[HTP_KEY_LEN];
static slot_t g_slot[HTP_NONCE_SLOTS];
static uint32_t g_next_id = 1;
static uint64_t g_last_seq;
static int g_rnd = -1, g_sup = -1;
static htp_ring_t g_ring;
static htp_logger_t g_lg;

enum { R_GRANTED = HTP_V_GRANTED, R_FORGED = HTP_V_FORGED, R_REPLAY = HTP_V_REPLAY, R_ORDER = HTP_V_ORDER,
       R_STALE = HTP_V_STALE, R_UNKNOWN = HTP_V_UNKNOWN, R_MALFORMED = HTP_V_MALFORMED, R_NOSUP = HTP_V_NOSUP,
       R_N = HTP_V_N };
static const char *why_name[R_N] = {"granted", "forged", "replay", "out-of-order", "stale", "unknown-nonce",
                                    "malformed", "no-supervisor"};
static unsigned g_count[R_N];
static htp_ver_pub_t *g_pub;

typedef union {
    uint16_t type;
    struct _pulse pulse;
    htp_nonce_req_t nr;
    htp_token_t tk;
    char raw[96];
} ver_msg_t;

static int load_key(const char *path)
{
    char hex[2 * HTP_KEY_LEN + 8];
    FILE *f = fopen(path, "r");
    if (!f)
        return -1;
    size_t n = fread(hex, 1, sizeof hex - 1, f);
    fclose(f);
    hex[n] = 0;
    for (int i = 0; i < HTP_KEY_LEN; i++) {
        unsigned b;
        if (sscanf(hex + 2 * i, "%2x", &b) != 1)
            return -1;
        g_key[i] = (uint8_t)b;
    }
    return 0;
}

static void put_le(uint8_t *p, uint64_t v, int n)
{
    for (int i = 0; i < n; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

/* MAC input, field by field, little-endian: "HTP1" | seq (8) | nonce id (4) | nonce (16) */
static void token_mac(uint64_t seq, uint32_t id, const uint8_t *nonce, uint8_t *mac)
{
    uint8_t msg[4 + 8 + 4 + HTP_NONCE_LEN];
    unsigned int len = HTP_MAC_LEN;
    memcpy(msg, "HTP1", 4);
    put_le(msg + 4, seq, 8);
    put_le(msg + 12, id, 4);
    memcpy(msg + 16, nonce, HTP_NONCE_LEN);
    HMAC(EVP_sha256(), g_key, HTP_KEY_LEN, msg, sizeof msg, mac, &len);
}

static slot_t *find_slot(uint32_t id)
{
    for (int i = 0; i < HTP_NONCE_SLOTS; i++)
        if (g_slot[i].id == id && id != 0)
            return &g_slot[i];
    return NULL;
}

static int check(const htp_token_t *t, uint64_t now, slot_t **out)
{
    slot_t *s = find_slot(t->nonce_id);
    if (!s)
        return R_UNKNOWN;
    if (now - s->issue_ns + HTP_BRAKE_LEAD_MS * HTP_MS >= HTP_GRANT_MS * HTP_MS)
        return R_STALE; /* its grant would already be over */
    uint8_t mac[HTP_MAC_LEN];
    token_mac(t->seq, t->nonce_id, s->nonce, mac);
    if (CRYPTO_memcmp(mac, t->mac, HTP_MAC_LEN) != 0)
        return R_FORGED;
    if (s->used)
        return R_REPLAY;
    if (t->seq <= g_last_seq)
        return R_ORDER;
    *out = s;
    return R_GRANTED;
}

int main(int argc, char **argv)
{
    const char *keyfile = argc > 1 ? argv[1] : HTP_DIR "/key.hex";
    if (load_key(keyfile) != 0) {
        fprintf(stderr, "verifier: cannot read key %s\n", keyfile);
        return 1;
    }
    g_rnd = open("/dev/urandom", O_RDONLY);
    name_attach_t *att = name_attach(NULL, HTP_NAME_VER, 0);
    g_pub = htp_shm(HTP_SHM_VER, sizeof *g_pub, 1);
    if (g_rnd == -1 || !att || !g_pub) {
        perror("verifier: urandom/name_attach/shm");
        return 1;
    }
    g_lg.rings[0] = &g_ring;
    g_lg.n = 1;
    if (htp_logger_start(&g_lg, HTP_DIR "/verifier.log") != 0) {
        perror("log");
        return 1;
    }
    g_sup = htp_open_retry(HTP_NAME_SUP, 50);
    if (g_sup == -1) {
        perror("name_open " HTP_NAME_SUP);
        return 1;
    }
    htp_prio(HTP_PRIO_VER);
    unsigned char fp[EVP_MAX_MD_SIZE];
    unsigned int fpl = 0;
    EVP_Digest(g_key, HTP_KEY_LEN, fp, &fpl, EVP_sha256(), NULL);
    htp_log(&g_ring, "VERIFIER up key_fp=%02x%02x%02x%02x stale_after_ms=%u", fp[0], fp[1], fp[2], fp[3],
            HTP_GRANT_MS - HTP_BRAKE_LEAD_MS);

    unsigned next_slot = 0;
    for (;;) {
        ver_msg_t m;
        struct _msg_info info;
        int rcvid = MsgReceive(att->chid, &m, sizeof m, &info);
        if (rcvid == -1)
            continue;
        if (rcvid == 0) {
            if (m.pulse.code == _PULSE_CODE_DISCONNECT)
                ConnectDetach(m.pulse.scoid);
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
        if (m.type == HTP_MSG_NONCE) {
            slot_t *s = &g_slot[next_slot++ % HTP_NONCE_SLOTS];
            htp_nonce_rep_t r;
            if (read(g_rnd, s->nonce, HTP_NONCE_LEN) != HTP_NONCE_LEN) {
                MsgError(rcvid, EIO);
                continue;
            }
            s->id = g_next_id++;
            s->issue_ns = htp_now_ns();
            s->used = 0;
            r.id = s->id;
            memcpy(r.nonce, s->nonce, HTP_NONCE_LEN);
            MsgReply(rcvid, EOK, &r, sizeof r);
            continue;
        }
        if (m.type != HTP_MSG_TOKEN) {
            MsgError(rcvid, EINVAL);
            continue;
        }
        htp_token_rep_t rep;
        uint64_t now = htp_now_ns();
        slot_t *s = NULL;
        int r = info.msglen < (ssize_t)sizeof(htp_token_t) ? R_MALFORMED : check(&m.tk, now, &s);
        if (r == R_GRANTED) {
            s->used = 1;
            g_last_seq = m.tk.seq;
            htp_grant_t g = {HTP_MSG_GRANT, 0, m.tk.nonce_id, m.tk.seq, s->issue_ns, now};
            if (MsgSend(g_sup, &g, sizeof g, NULL, 0) == -1) {
                /* the supervisor may have restarted: reconnect once; the grant is lost either way, never late */
                ConnectDetach(g_sup);
                g_sup = name_open(HTP_NAME_SUP, 0);
                htp_log(&g_ring, "SUPERVISOR %s", g_sup == -1 ? "unreachable" : "reconnected");
                r = R_NOSUP;
            }
        }
        g_count[r]++;
        HTP_PUB_BEGIN(g_pub);
        memcpy(g_pub->count, g_count, sizeof g_count);
        HTP_PUB_END(g_pub);
        if (r == R_GRANTED)
            htp_log(&g_ring, "TOKEN seq=%llu id=%u age_ms=%.1f -> granted (granted=%u)",
                    (unsigned long long)m.tk.seq, m.tk.nonce_id, s ? htp_ms(now - s->issue_ns) : -1.0,
                    g_count[R_GRANTED]);
        else
            htp_log(&g_ring, "REJECT %s seq=%llu id=%u (forged=%u replay=%u out-of-order=%u stale=%u unknown=%u)",
                    why_name[r], (unsigned long long)m.tk.seq, m.tk.nonce_id, g_count[R_FORGED],
                    g_count[R_REPLAY], g_count[R_ORDER], g_count[R_STALE], g_count[R_UNKNOWN]);
        rep.ok = r == R_GRANTED;
        snprintf(rep.why, sizeof rep.why, "%s", why_name[r]);
        MsgReply(rcvid, EOK, &rep, sizeof rep);
    }
    return 0;
}
