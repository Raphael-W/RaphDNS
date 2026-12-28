#ifndef DNS_CACHE_H
#define DNS_CACHE_H
#include <stdint.h>
#include <time.h>
#include <sqlite3.h>

#include "packet.h"

typedef enum {
    TRUST_ADDITIONAL = 0,
    TRUST_AUTHORITY = 1,
    TRUST_ANSWER_NON_AUTHORITATIVE = 2,
    TRUST_ANSWER_AUTHORITATIVE = 3,
} cache_trust_level;

typedef enum {
    KIND_POSITIVE = 0,
    KIND_NXDOMAIN = 1,
    KIND_NO_DATA = 2
} cache_record_kind;

typedef struct {
    uint16_t type;     // A/AAAA/CNAME etc.
    uint16_t class;    // Network
    uint32_t ttl;      // Time to live (cache length)
    uint16_t rdlength; // Byte length of resource data
    uint8_t *rdata;    // Resource data (e.g. IP address)
} cache_record;

typedef struct cache_entry {
    uint64_t hash;
    time_t expires_at;
    time_t ttl;
    time_t updated_at;
    char *name;
    char *soa_name; // Owner of the SOA in a negative entry (its zone), NULL for positive entries
    uint16_t type;
    uint16_t class;
    cache_record *records;
    size_t record_count;
    cache_trust_level trust;
    cache_record_kind kind;
    bool prefetched;
    struct cache_entry *next;
} cache_entry;

typedef struct cache {
    cache_entry **buckets;
    size_t bucket_count;
    size_t entry_count;
} cache;

void cache_close(void);
int cache_init(sqlite3 *conn);
bool cache_save(const cache *c);
int cache_load(cache *c);

cache cache_create(size_t bucket_count);
void resize_cache(cache *c, size_t new_count);
void cache_free(cache *c);
void cache_insert(cache *c, const dns_packet *p, const char *zone, bool prefetched);
bool cache_lookup(cache *c, const dns_question *q, dns_packet *out, bool *prefetched, bool follow_cname_chain);
time_t cache_lookup_expiry(cache *c, const dns_question *q);
time_t cache_lookup_ttl(cache *c, const dns_question *q);
double cache_lookup_ttl_fraction_remaining(cache *c, const dns_question *q);

#endif // DNS_CACHE_H
