/* nat.c - see nat.h */
#include "common.h"
#include "nat.h"

#define NAT_SIZE 2048                           /* power of two; max concurrent proxied connections is about half */
typedef struct {
    uint8_t  used;                              /* 0 empty, 1 live, 2 deleted */
    uint32_t srv_ip, cli_ip;                    /* network byte order, as in the packet */
    uint16_t sp, dp;                            /* client source port, original destination port (host order) */
    uint64_t last_ns, closing_ns;
    ng_chain_t chain;
} nat_t;

static nat_t   *tab;
static int      live;
static ng_mutex lk;
static uint16_t relay;
static int      inited;

static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static void     wr32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static uint16_t rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static void     wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)(v & 255); }

void nat_init(uint16_t relay_port) {
    if (!inited) { ng_mutex_init(&lk); tab = calloc(NAT_SIZE, sizeof *tab); inited = 1; }
    relay = relay_port;
}
int nat_active(void) { return inited && relay != 0; }
int nat_count(void)  { return live; }

static uint32_t slot_of(uint32_t srv, uint16_t sp) {
    uint32_t h = srv * 2654435761u ^ (uint32_t)sp * 40503u;
    return (h ^ (h >> 15)) & (NAT_SIZE - 1);
}
static nat_t *find(uint32_t srv, uint16_t sp) {        /* lock held */
    uint32_t i = slot_of(srv, sp);
    for (uint32_t n = 0; n < NAT_SIZE; n++, i = (i + 1) & (NAT_SIZE - 1)) {
        nat_t *e = &tab[i];
        if (!e->used) return NULL;
        if (e->used == 1 && e->srv_ip == srv && e->sp == sp) return e;
    }
    return NULL;
}
static nat_t *add(uint32_t srv, uint16_t sp) {         /* lock held; NULL if table is too full */
    if (live >= NAT_SIZE / 2) return NULL;
    uint32_t i = slot_of(srv, sp);
    for (uint32_t n = 0; n < NAT_SIZE; n++, i = (i + 1) & (NAT_SIZE - 1))
        if (tab[i].used != 1) { live++; return &tab[i]; }
    return NULL;
}

/* ---- RFC 1071 checksums ---- */
static uint32_t sum16(const uint8_t *d, size_t n, uint32_t s) {
    for (; n > 1; d += 2, n -= 2) s += (uint32_t)((d[0] << 8) | d[1]);
    if (n) s += (uint32_t)(d[0] << 8);
    return s;
}
static uint16_t fold(uint32_t s) { while (s >> 16) s = (s & 0xffff) + (s >> 16); return (uint16_t)~s; }

static void fix_checksums(uint8_t *p, uint32_t len, uint32_t ihl) {
    wr16(p + 2, (uint16_t)len);                         /* large-send packets carry length 0: make it real */
    p[10] = p[11] = 0;
    wr16(p + 10, fold(sum16(p, ihl, 0)));
    uint32_t tl = len - ihl;
    uint8_t *t = p + ihl;
    t[16] = t[17] = 0;
    uint32_t s = sum16(p + 12, 8, 0) + 6 + tl;          /* pseudo header: src, dst, proto 6, tcp length */
    s = sum16(t, tl, s);
    wr16(t + 16, fold(s));
}

/* basic validation: IPv4, TCP, sane lengths. Returns ihl (and tcp header length) or 0 */
static uint32_t parse(const uint8_t *p, uint32_t len, uint32_t *thl) {
    if (len < 40 || (p[0] >> 4) != 4 || p[9] != 6 || len > 65535) return 0;
    uint32_t ihl = (uint32_t)(p[0] & 15) * 4;
    if (ihl < 20 || len < ihl + 20) return 0;
    if (rd16(p + 6) & 0x1fff) return 0;                 /* fragment: not handled */
    uint32_t t = (uint32_t)(p[ihl + 12] >> 4) * 4;
    if (t < 20 || len < ihl + t) return 0;
    *thl = t;
    return ihl;
}

int nat_is_ipv4_tcp_syn(const uint8_t *p, uint32_t len) {
    uint32_t thl; uint32_t ihl = parse(p, len, &thl);
    if (!ihl) return 0;
    uint8_t f = p[ihl + 13];
    return (f & 0x02) && !(f & 0x10) && !(f & 0x04);
}

int nat_to_relay(uint8_t *p, uint32_t len, int create_ok, const ng_chain_t *chain) {
    uint32_t thl, ihl = parse(p, len, &thl);
    if (!ihl || !relay) return 0;
    uint8_t *t = p + ihl;
    uint32_t cli = rd32(p + 12), srv = rd32(p + 16);
    uint16_t sp = rd16(t), dp = rd16(t + 2);
    uint8_t flags = t[13];
    uint64_t now = ng_now_ns();
    ng_mutex_lock(&lk);
    nat_t *e = find(srv, sp);
    if (e && !(e->dp == dp && e->cli_ip == cli)) e = NULL;               /* same port reused for another destination */
    if (!e) {
        if (!(create_ok && chain && (flags & 0x02) && !(flags & 0x10)) ) { ng_mutex_unlock(&lk); return 0; }
        nat_t *old = find(srv, sp);                                      /* stale entry for this key: replace it */
        e = old ? old : add(srv, sp);
        if (!e) { ng_mutex_unlock(&lk); return 0; }                      /* table full: connection goes direct */
        memset(e, 0, sizeof *e);
        e->used = 1; e->srv_ip = srv; e->cli_ip = cli; e->sp = sp; e->dp = dp; e->chain = *chain;
    }
    e->last_ns = now;
    if (flags & 0x04) e->closing_ns = now;                               /* RST: entry can go soon */
    ng_mutex_unlock(&lk);
    wr32(p + 12, srv);                                                   /* appears to come FROM the real server ... */
    wr32(p + 16, cli);                                                   /* ... TO this machine, at the relay port */
    wr16(t + 2, relay);
    fix_checksums(p, len, ihl);
    return 1;
}

int nat_from_relay(uint8_t *p, uint32_t len) {
    uint32_t thl, ihl = parse(p, len, &thl);
    if (!ihl || !relay) return 0;
    uint8_t *t = p + ihl;
    if (rd16(t) != relay) return 0;
    uint32_t srv = rd32(p + 16);
    uint16_t sp = rd16(t + 2);
    uint64_t now = ng_now_ns();
    ng_mutex_lock(&lk);
    nat_t *e = find(srv, sp);
    if (!e) { ng_mutex_unlock(&lk); return 0; }
    uint32_t cli = e->cli_ip; uint16_t dp = e->dp;
    e->last_ns = now;
    if (t[13] & 0x04) e->closing_ns = now;
    ng_mutex_unlock(&lk);
    wr32(p + 12, srv);                                                   /* from the real server (original port) ... */
    wr16(t, dp);
    wr32(p + 16, cli);                                                   /* ... to the client socket */
    fix_checksums(p, len, ihl);
    return 1;
}

int nat_lookup(uint32_t peer_ip, uint16_t peer_port, uint32_t *dip, uint16_t *dport, ng_chain_t *chain) {
    int rc = -1;
    if (!inited) return -1;
    ng_mutex_lock(&lk);
    nat_t *e = find(peer_ip, peer_port);
    if (e) { *dip = e->srv_ip; *dport = e->dp; *chain = e->chain; e->last_ns = ng_now_ns(); rc = 0; }
    ng_mutex_unlock(&lk);
    return rc;
}

void nat_sweep(void) {
    if (!inited) return;
    uint64_t now = ng_now_ns();
    ng_mutex_lock(&lk);
    for (uint32_t i = 0; i < NAT_SIZE; i++) {
        nat_t *e = &tab[i];
        if (e->used != 1) continue;
        if ((e->closing_ns && now - e->closing_ns > 10ull * 1000000000ull) || now - e->last_ns > 300ull * 1000000000ull) {
            e->used = 2; live--;
        }
    }
    if (live == 0) memset(tab, 0, NAT_SIZE * sizeof *tab);               /* no entries: also clears the tombstones */
    ng_mutex_unlock(&lk);
}
