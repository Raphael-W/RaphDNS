#ifndef DNS_CACHE_H
#define DNS_CACHE_H
#include <stdint.h>
#include <time.h>

#include "packet.h"

typedef enum {
    TRUST_ADDITIONAL = 0,
    TRUST_AUTHORITY = 1,
    TRUST_ANSWER_NON_AUTHORITATIVE = 2,
    TRUST_ANSWER_AUTHORITATIVE = 3,
} trust_level;

typedef enum {
    KIND_POSITIVE = 0,
    KIND_NXDOMAIN = 1,
    KIND_NO_DATA = 2
} record_kind;

typedef struct cache_entry {
    uint64_t hash;
    time_t expires_at;
    time_t ttl;
    time_t updated_at;
    char name[256];
    uint16_t type;
    uint16_t class;
    dns_record *records;
    size_t record_count;
    trust_level trust;
    record_kind kind;
    bool prefetched;
    struct cache_entry *next;
} cache_entry;

typedef struct cache {
    cache_entry **buckets;
    size_t bucket_count;
    size_t entry_count;
} cache;

cache cache_create(size_t bucket_count);
void resize_cache(cache *c, size_t new_count);
void cache_free(cache *c);
void cache_insert(cache *c, const dns_packet *p, const char *zone, bool prefetched);
bool cache_lookup(cache *c, const dns_question *q, dns_packet *out, bool *prefetched, bool follow_cname_chain);
time_t cache_lookup_expiry(cache *c, const dns_question *q);
time_t cache_lookup_ttl(cache *c, const dns_question *q);

#endif // DNS_CACHE_H
