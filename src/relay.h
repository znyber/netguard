/* relay.h - local transparent relay + proxy client (SOCKS5 / SOCKS4(a) / HTTP CONNECT, chains, logins) */
#ifndef NG_RELAY_H
#define NG_RELAY_H
#include "engine.h"

/* Called for every connection the relay accepts. peer = who connected (as seen by the relay). Return 0 and fill
 * the real destination + proxy chain, or non-zero to reject (not one of ours). */
typedef int (*relay_lookup_fn)(uint32_t peer_ip_be, uint16_t peer_port, uint32_t *dst_ip_be, uint16_t *dst_port, ng_chain_t *chain);

int  relay_start(int port, relay_lookup_fn lookup);   /* listens on 0.0.0.0, tries port..port+9; returns port or -1 */
void relay_stop(void);
int  relay_port(void);

/* Open a connection to host:port (or ip_be:port when host == NULL) through the chain. Returns a socket
 * (SOCKET on Windows) or -1 with err filled. Used by the relay and by the GUI's "Test" button. */
long long relay_chain_connect(const ng_chain_t *chain, const char *host, uint32_t ip_be, uint16_t port, int timeout_ms, char *err, size_t errn);
void relay_close_socket(long long s);
#endif
