/* relay.c - transparent relay: accepts connections the packet layer redirected to us, looks up where they were
 * really going and opens them through the configured proxy chain, then pumps bytes both ways. */
#include "common.h"
#include "relay.h"
#ifndef _WIN32
  #include <sys/socket.h>
  #include <sys/select.h>
  #include <sys/time.h>
  #include <netinet/in.h>
  #include <netinet/tcp.h>
  #include <arpa/inet.h>
  #include <netdb.h>
  #include <fcntl.h>
  #include <errno.h>
  typedef int rsock;
  #define BADS (-1)
  #define sclose close
  #define SHUT_SEND SHUT_WR
#else
  typedef SOCKET rsock;
  #define BADS INVALID_SOCKET
  #define sclose closesocket
  #define SHUT_SEND SD_SEND
#endif

static rsock g_ls = BADS;
static volatile int g_stop, g_port;
static relay_lookup_fn g_lookup;

/* ------------------------------------------------------------ socket helpers */
static void set_tmo(rsock s, int ms) {
#ifdef _WIN32
    DWORD t = (DWORD)ms;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&t, sizeof t);
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&t, sizeof t);
#else
    struct timeval tv; tv.tv_sec = ms / 1000; tv.tv_usec = (ms % 1000) * 1000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
#endif
}
static void set_nb(rsock s, int on) {
#ifdef _WIN32
    u_long m = on; ioctlsocket(s, FIONBIO, &m);
#else
    int f = fcntl(s, F_GETFL, 0); fcntl(s, F_SETFL, on ? (f | O_NONBLOCK) : (f & ~O_NONBLOCK));
#endif
}
static int io_send(rsock s, const void *b, size_t n) {
    const char *p = b;
    while (n) { int w = (int)send(s, p, (int)n, 0); if (w <= 0) return -1; p += w; n -= (size_t)w; }
    return 0;
}
static int io_recv(rsock s, void *b, size_t n) {              /* exactly n bytes */
    char *p = b;
    while (n) { int r = (int)recv(s, p, (int)n, 0); if (r <= 0) return -1; p += r; n -= (size_t)r; }
    return 0;
}

static rsock tcp_connect(const char *host, uint16_t port, int tmo, char *err, size_t en) {
    char ps[8]; snprintf(ps, sizeof ps, "%u", (unsigned)port);
    struct addrinfo hints, *res = NULL, *a;
    memset(&hints, 0, sizeof hints); hints.ai_family = AF_UNSPEC; hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, ps, &hints, &res)) { snprintf(err, en, "cannot resolve %s", host); return BADS; }
    rsock s = BADS;
    for (a = res; a && s == BADS; a = a->ai_next) {
        rsock c = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (c == BADS) continue;
        set_nb(c, 1);
        int ok = connect(c, a->ai_addr, (int)a->ai_addrlen) == 0;
        if (!ok) {
#ifdef _WIN32
            int inprog = WSAGetLastError() == WSAEWOULDBLOCK;
#else
            int inprog = errno == EINPROGRESS;
#endif
            if (inprog) {
                fd_set w, x; FD_ZERO(&w); FD_ZERO(&x); FD_SET(c, &w); FD_SET(c, &x);
                struct timeval tv; tv.tv_sec = tmo / 1000; tv.tv_usec = (tmo % 1000) * 1000;
                if (select((int)c + 1, NULL, &w, &x, &tv) > 0 && FD_ISSET(c, &w) && !FD_ISSET(c, &x)) {
                    int soerr = 0; socklen_t sl = sizeof soerr;
                    getsockopt(c, SOL_SOCKET, SO_ERROR, (char *)&soerr, &sl);
                    ok = soerr == 0;
                }
            }
        }
        if (ok) { set_nb(c, 0); s = c; } else sclose(c);
    }
    freeaddrinfo(res);
    if (s == BADS) snprintf(err, en, "cannot connect to %s:%u", host, (unsigned)port);
    else { int one = 1; setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one); }
    return s;
}

/* ------------------------------------------------------------ proxy protocols */
static const char *socks5_reason(int c) {
    switch (c) {
        case 1: return "general failure";        case 2: return "not allowed by ruleset";
        case 3: return "network unreachable";    case 4: return "host unreachable";
        case 5: return "connection refused";     case 6: return "TTL expired";
        case 7: return "command not supported";  case 8: return "address type not supported";
        default: return "unknown";
    }
}

static void target_str(const char *host, uint32_t ip_be, char *out, size_t n) {
    if (host) snprintf(out, n, "%s", host);
    else { struct in_addr a; a.s_addr = ip_be; inet_ntop(AF_INET, &a, out, (socklen_t)n); }
}

static int hs_socks5(rsock s, const ng_proxy_t *px, const char *host, uint32_t ip_be, uint16_t port, char *err, size_t en) {
    uint8_t b[300]; size_t n;
    struct in_addr lit;
    if (host && inet_pton(AF_INET, host, &lit) == 1) { ip_be = lit.s_addr; host = NULL; }   /* IP literal: send as address */
    int auth = px->user[0] != 0;
    b[0] = 5; b[1] = auth ? 2 : 1; b[2] = 0; if (auth) b[3] = 2;
    if (io_send(s, b, auth ? 4 : 3) || io_recv(s, b, 2)) { snprintf(err, en, "SOCKS5: no answer to greeting"); return -1; }
    if (b[0] != 5 || b[1] == 0xFF) { snprintf(err, en, "SOCKS5: proxy accepts none of our login methods"); return -1; }
    if (b[1] == 2) {
        size_t ul = strlen(px->user), pl = strlen(px->pass);
        n = 0; b[n++] = 1; b[n++] = (uint8_t)ul; memcpy(b + n, px->user, ul); n += ul;
        b[n++] = (uint8_t)pl; memcpy(b + n, px->pass, pl); n += pl;
        if (io_send(s, b, n) || io_recv(s, b, 2)) { snprintf(err, en, "SOCKS5: no answer to login"); return -1; }
        if (b[1] != 0) { snprintf(err, en, "SOCKS5: wrong user name or password"); return -1; }
    } else if (b[1] != 0) { snprintf(err, en, "SOCKS5: unsupported login method %d", b[1]); return -1; }
    n = 0; b[n++] = 5; b[n++] = 1; b[n++] = 0;
    if (host) {
        size_t hl = strlen(host);
        if (hl > 255) { snprintf(err, en, "host name too long"); return -1; }
        b[n++] = 3; b[n++] = (uint8_t)hl; memcpy(b + n, host, hl); n += hl;
    } else { b[n++] = 1; memcpy(b + n, &ip_be, 4); n += 4; }
    b[n++] = (uint8_t)(port >> 8); b[n++] = (uint8_t)(port & 255);
    if (io_send(s, b, n) || io_recv(s, b, 4)) { snprintf(err, en, "SOCKS5: no answer to CONNECT"); return -1; }
    if (b[0] != 5 || b[1] != 0) { snprintf(err, en, "SOCKS5 refused: %s (code %d)", socks5_reason(b[1]), b[1]); return -1; }
    size_t skip = b[3] == 1 ? 4 : b[3] == 4 ? 16 : 0;
    if (b[3] == 3) { uint8_t l; if (io_recv(s, &l, 1)) return -1; skip = l; }
    uint8_t scratch[300];
    if (io_recv(s, scratch, skip + 2)) { snprintf(err, en, "SOCKS5: truncated reply"); return -1; }
    return 0;
}

static int hs_socks4(rsock s, const ng_proxy_t *px, const char *host, uint32_t ip_be, uint16_t port, char *err, size_t en) {
    (void)px;
    uint8_t b[400]; size_t n = 0;
    struct in_addr lit;
    if (host && inet_pton(AF_INET, host, &lit) == 1) { ip_be = lit.s_addr; host = NULL; }
    b[n++] = 4; b[n++] = 1; b[n++] = (uint8_t)(port >> 8); b[n++] = (uint8_t)(port & 255);
    if (host) { b[n++] = 0; b[n++] = 0; b[n++] = 0; b[n++] = 1; }           /* SOCKS4a: name follows */
    else { memcpy(b + n, &ip_be, 4); n += 4; }
    b[n++] = 0;                                                            /* empty user id */
    if (host) { size_t hl = strlen(host); if (hl > 250) { snprintf(err, en, "host name too long"); return -1; } memcpy(b + n, host, hl); n += hl; b[n++] = 0; }
    if (io_send(s, b, n) || io_recv(s, b, 8)) { snprintf(err, en, "SOCKS4: no answer"); return -1; }
    if (b[1] != 0x5A) { snprintf(err, en, "SOCKS4 refused (code %d)", b[1]); return -1; }
    return 0;
}

static void b64(const char *in, size_t n, char *out) {
    static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint8_t)in[i] << 16 | (i + 1 < n ? (uint8_t)in[i + 1] << 8 : 0) | (i + 2 < n ? (uint8_t)in[i + 2] : 0);
        out[o++] = T[v >> 18 & 63]; out[o++] = T[v >> 12 & 63];
        out[o++] = i + 1 < n ? T[v >> 6 & 63] : '='; out[o++] = i + 2 < n ? T[v & 63] : '=';
    }
    out[o] = 0;
}

static int hs_http(rsock s, const ng_proxy_t *px, const char *host, uint32_t ip_be, uint16_t port, char *err, size_t en) {
    char tgt[200], req[700], cred[160], enc[260];
    target_str(host, ip_be, tgt, sizeof tgt);
    int n = snprintf(req, sizeof req, "CONNECT %s:%u HTTP/1.1\r\nHost: %s:%u\r\n", tgt, (unsigned)port, tgt, (unsigned)port);
    if (px->user[0]) {
        snprintf(cred, sizeof cred, "%s:%s", px->user, px->pass);
        b64(cred, strlen(cred), enc);
        n += snprintf(req + n, sizeof req - (size_t)n, "Proxy-Authorization: Basic %s\r\n", enc);
    }
    n += snprintf(req + n, sizeof req - (size_t)n, "\r\n");
    if (io_send(s, req, (size_t)n)) { snprintf(err, en, "HTTP proxy: send failed"); return -1; }
    char r[2048]; size_t got = 0;                                          /* read byte by byte: stop exactly at the blank line */
    while (got + 1 < sizeof r) {
        if (io_recv(s, r + got, 1)) { snprintf(err, en, "HTTP proxy: connection closed during reply"); return -1; }
        got++; r[got] = 0;
        if (got >= 4 && !memcmp(r + got - 4, "\r\n\r\n", 4)) break;
    }
    int code = 0;
    if (sscanf(r, "HTTP/%*d.%*d %d", &code) != 1) { snprintf(err, en, "HTTP proxy: bad reply"); return -1; }
    if (code != 200) { snprintf(err, en, "HTTP proxy refused: %d%s", code, code == 407 ? " (login required or wrong)" : ""); return -1; }
    return 0;
}

static int handshake(rsock s, const ng_proxy_t *px, const char *host, uint32_t ip_be, uint16_t port, char *err, size_t en) {
    switch (px->type) {
        case NG_PX_SOCKS5: return hs_socks5(s, px, host, ip_be, port, err, en);
        case NG_PX_SOCKS4: return hs_socks4(s, px, host, ip_be, port, err, en);
        default:           return hs_http(s, px, host, ip_be, port, err, en);
    }
}

long long relay_chain_connect(const ng_chain_t *ch, const char *host, uint32_t ip_be, uint16_t port, int tmo, char *err, size_t en) {
    if (ch->n < 1) { snprintf(err, en, "empty proxy chain"); return -1; }
    rsock s = tcp_connect(ch->hop[0].host, ch->hop[0].port, tmo, err, en);
    if (s == BADS) return -1;
    set_tmo(s, tmo);
    for (int i = 0; i < ch->n; i++) {
        const char *th; uint32_t tip; uint16_t tp;
        if (i + 1 < ch->n) { th = ch->hop[i + 1].host; tip = 0; tp = ch->hop[i + 1].port; }      /* next proxy is the target */
        else               { th = host;                tip = ip_be; tp = port; }
        if (handshake(s, &ch->hop[i], th, tip, tp, err, en)) { sclose(s); return -1; }
    }
    return (long long)s;
}
void relay_close_socket(long long s) { if (s >= 0) sclose((rsock)s); }

/* ------------------------------------------------------------ pump + accept loop */
static void pump(rsock a, rsock b, int proxy_id, uint64_t *up, uint64_t *down) {
    char *buf = malloc(65536);
    if (!buf) return;
    int a_open = 1, b_open = 1, idle = 0;
    uint64_t pend_up = 0, pend_down = 0, last_flush = ng_now_ns();
    while ((a_open || b_open) && !g_stop) {
        fd_set rs; FD_ZERO(&rs);
        int mx = 0;
        if (a_open) { FD_SET(a, &rs); if ((int)a > mx) mx = (int)a; }
        if (b_open) { FD_SET(b, &rs); if ((int)b > mx) mx = (int)b; }
        struct timeval tv; tv.tv_sec = 1; tv.tv_usec = 0;
        int r = select(mx + 1, &rs, NULL, NULL, &tv);
        if (r < 0) break;
        if (r == 0) {
            if (pend_up || pend_down) {
                engine_proxy_live(proxy_id, 0, pend_up, pend_down);
                pend_up = pend_down = 0; last_flush = ng_now_ns();
            }
            if (++idle > 900) break;
            continue;
        }                   /* 15 min without a single byte */
        idle = 0;
        if (a_open && FD_ISSET(a, &rs)) {
            int n = (int)recv(a, buf, 65536, 0);
            if (n < 0) break;
            if (n == 0) { a_open = 0; shutdown(b, SHUT_SEND); }
            else { if (io_send(b, buf, (size_t)n)) break; *up += (uint64_t)n; pend_up += (uint64_t)n; }
        }
        if (b_open && FD_ISSET(b, &rs)) {
            int n = (int)recv(b, buf, 65536, 0);
            if (n < 0) break;
            if (n == 0) { b_open = 0; shutdown(a, SHUT_SEND); }
            else { if (io_send(a, buf, (size_t)n)) break; *down += (uint64_t)n; pend_down += (uint64_t)n; }
        }
        if (pend_up || pend_down) {
            uint64_t now = ng_now_ns();
            if (now - last_flush >= 250000000ull) {
                engine_proxy_live(proxy_id, 0, pend_up, pend_down);
                pend_up = pend_down = 0; last_flush = now;
            }
        }
    }
    if (pend_up || pend_down) engine_proxy_live(proxy_id, 0, pend_up, pend_down);
    free(buf);
}

typedef struct { rsock s; struct sockaddr_in peer; } conn_t;

static void log_fail(const char *proxy, uint32_t ip_be, uint16_t port, const char *err) {   /* throttled: 1 line / 2 s */
    static volatile uint64_t last; static volatile unsigned skipped;
    uint64_t now = ng_now_ns();
    if (now - last < 2000000000ull) { skipped++; return; }
    char ip[40]; target_str(NULL, ip_be, ip, sizeof ip);
    ng_log(NG_LOG_WARN, "proxy %s -> %s:%u failed: %s (+%u similar)", proxy, ip, (unsigned)port, err, skipped);
    last = now; skipped = 0;
}

static void conn_thread(void *arg) {
    conn_t *c = arg;
    uint32_t dip = 0; uint16_t dport = 0;
    ng_chain_t *ch = malloc(sizeof *ch);
    if (!ch || !g_lookup || g_lookup(c->peer.sin_addr.s_addr, ntohs(c->peer.sin_port), &dip, &dport, ch)) {
        sclose(c->s); free(c); free(ch); return;                             /* not a redirected connection of ours */
    }
    int one = 1; setsockopt(c->s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);
    char err[200] = "";
    long long p = relay_chain_connect(ch, NULL, dip, dport, 10000, err, sizeof err);
    if (p < 0) {
        log_fail(ch->hop[0].host, dip, dport, err);
        engine_proxy_account(ch->id[0], 0, 0, 0);
        sclose(c->s); free(c); free(ch); return;
    }
    set_tmo((rsock)p, 30000); set_tmo(c->s, 30000);
    uint64_t up = 0, down = 0;
    engine_proxy_live(ch->id[0], 1, 0, 0);
    pump(c->s, (rsock)p, ch->id[0], &up, &down);
    engine_proxy_live(ch->id[0], -1, 0, 0);
    engine_proxy_account(ch->id[0], 0, 0, 1);                                /* bytes already counted live */
    sclose((rsock)p); sclose(c->s); free(c); free(ch);
}

static void accept_loop(void *arg) {
    (void)arg;
    while (!g_stop) {
        rsock ls = g_ls;
        if (ls == BADS) break;
        fd_set rs; FD_ZERO(&rs); FD_SET(ls, &rs);
        struct timeval tv; tv.tv_sec = 0; tv.tv_usec = 500000;
        if (select((int)ls + 1, &rs, NULL, NULL, &tv) <= 0) continue;
        conn_t *c = malloc(sizeof *c);
        if (!c) continue;
        socklen_t pl = sizeof c->peer;
        c->s = accept(ls, (struct sockaddr *)&c->peer, &pl);
        if (c->s == BADS || c->peer.sin_family != AF_INET) { if (c->s != BADS) sclose(c->s); free(c); continue; }
        if (ng_thread_start(conn_thread, c)) { sclose(c->s); free(c); }
    }
}

int relay_start(int port, relay_lookup_fn lookup) {
    g_lookup = lookup; g_stop = 0;
    for (int p = port; p < port + 10; p++) {
        rsock s = socket(AF_INET, SOCK_STREAM, 0);
        if (s == BADS) return -1;
#ifndef _WIN32
        int one = 1; setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
#endif
        struct sockaddr_in a; memset(&a, 0, sizeof a);
        a.sin_family = AF_INET; a.sin_port = htons((uint16_t)p); a.sin_addr.s_addr = htonl(INADDR_ANY);
        if (!bind(s, (struct sockaddr *)&a, sizeof a) && !listen(s, 128)) {
            g_ls = s; g_port = p;
            return ng_thread_start(accept_loop, NULL) ? -1 : p;
        }
        sclose(s);
    }
    return -1;
}
void relay_stop(void) { g_stop = 1; rsock s = g_ls; g_ls = BADS; g_port = 0; if (s != BADS) sclose(s); }
int  relay_port(void) { return g_port; }
