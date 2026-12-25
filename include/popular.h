#ifndef DNS_POPULAR_H
#define DNS_POPULAR_H

#include "packet.h"
#include "cache.h"
#include <time.h>
#include <sqlite3.h>

typedef struct popular_question_entry {
    dns_question question;
    double count; // Count decays over time, so count must be able to store floats
    time_t refetched_expiry;

    uint64_t hash;
    struct popular_question_entry *next;
} popular_question_entry;

typedef struct popular_counts {
    popular_question_entry **buckets;
    size_t bucket_count;
    size_t entry_count;
} popular_counts;

void popular_close(void);
int popular_init(sqlite3 *conn);
popular_counts popular_counts_create(size_t bucket_count);
void popular_counts_resize(popular_counts *c, size_t new_count);
void popular_counts_free(popular_counts *c);
void popular_counts_increment(popular_counts *c, const dns_question *q);
double popular_counts_lookup(popular_counts *c, const dns_question *q);
bool popular_counts_save(const popular_counts *c, const char *path);
int popular_counts_load(popular_counts *c, const char *path, const double half_life);

typedef struct popular_heap {
    popular_question_entry **questions;
    size_t entry_count;
    size_t capacity;
} popular_heap;

popular_heap popular_heap_create(size_t count);
bool popular_heap_offer(popular_heap *h, popular_question_entry *q);

void popular_refresh(cache *c, popular_counts *qc, popular_heap *h, const double decay_factor);

#endif // DNS_POPULAR_H
