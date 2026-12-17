/* nat.h - transparent redirection of TCP connections to the local relay (IPv4), packet rewriting + connection table.
 *
 * client -> server packet  (A:sp -> S:dp)   becomes   (S:sp -> A:relay)   delivered as INBOUND, so the local relay
 * socket sees a connection "from S:sp". The relay reads the real destination from this table.
 * relay  -> client packet  (A:relay -> S:sp) becomes  (S:dp -> A:sp)      delivered as INBOUND to the client.
 * (the same address-swap trick as WinDivert's streamdump sample)                                              */
#ifndef NG_NAT_H
#define NG_NAT_H
#include "engine.h"

void nat_init(uint16_t relay_port);
int  nat_active(void);                                  /* any entries / relay configured */
/* Outbound client packet. Rewrites in place and returns 1 if it belongs to a proxied connection (existing entry,
 * or a new one when create_ok and the packet is a SYN); returns 0 and leaves the packet alone otherwise. */
int  nat_to_relay(uint8_t *pkt, uint32_t len, int create_ok, const ng_chain_t *chain);
/* Outbound packet from the relay (source port = relay port). Returns 1 if rewritten in place. */
int  nat_from_relay(uint8_t *pkt, uint32_t len);
/* Relay asks: who was this connection really for? 0 = found. */
int  nat_lookup(uint32_t peer_ip_be, uint16_t peer_port, uint32_t *dst_ip_be, uint16_t *dst_port, ng_chain_t *chain);
void nat_sweep(void);                                   /* drop finished / idle entries; call about once a second */
int  nat_count(void);
int  nat_is_ipv4_tcp_syn(const uint8_t *pkt, uint32_t len);   /* plain SYN (no ACK) of an IPv4 TCP packet */
#endif
