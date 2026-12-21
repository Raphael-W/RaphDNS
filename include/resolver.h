#ifndef DNS_RESOLVER_H
#define DNS_RESOLVER_H
#include <stdint.h>

#include "cache.h"
#include "pending.h"

#define EDNS_UDP_SIZE 1232

typedef enum {
    RESOLVE_SEND,
    RESOLVE_DONE,
    RESOLVE_FAILED
} resolver_step;

resolver_step resolver_start(cache *c, pending_query *q, uint8_t *out, size_t out_size, int *out_len, char *next_ip);
resolver_step resolver_on_response(cache *c, pending_query **qp, dns_packet *reply, uint8_t *out, size_t out_size, int *out_len, char *next_ip);
void resolver_add_cnames(const pending_query *q, dns_packet *reply);
resolver_step resolver_on_timeout(cache *c, pending_query **qp, uint8_t *out, size_t out_size, int *out_len, char *next_ip);

#endif // DNS_RESOLVER_H
