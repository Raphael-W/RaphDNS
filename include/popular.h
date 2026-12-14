#ifndef DNS_POPULAR_H
#define DNS_POPULAR_H

#include "packet.h"
#include "cache.h"
#include <time.h>

typedef struct question_entry {
    dns_question question;
    double count; // Count decays over time, so count must be able to store floats
    time_t refetched_expiry;

    uint64_t hash;
    struct question_entry *next;
} question_entry;

typedef struct query_counts {
    question_entry **buckets;
    size_t bucket_count;
    size_t entry_count;
} query_counts;

query_counts query_counts_create(size_t bucket_count);
void resize_query_counts(query_counts *c, size_t new_count);
void query_counts_free(query_counts *c);
void query_counts_increment(query_counts *c, const dns_question *q);
double query_counts_lookup(query_counts *c, const dns_question *q);
bool query_counts_save(const query_counts *c, const char *path);
int query_counts_load(query_counts *c, const char *path, double half_life);

typedef struct heap {
    question_entry **questions;
    size_t entry_count;
    size_t capacity;
} heap;

heap heap_create(size_t count);
bool heap_offer(heap *h, question_entry *q);

void popular_refresh(cache *c, query_counts *qc, heap *h, const double decay_factor);

#endif // DNS_POPULAR_H
