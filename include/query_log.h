#ifndef DNS_QUERY_LOG_H
#define DNS_QUERY_LOG_H

#include "packet.h"
#include <netinet/in.h>
#include <sqlite3.h>

typedef enum {
    OUTCOME_RESOLVED = 0,
    OUTCOME_ANSWERED = 1,
    OUTCOME_PREFETCHED = 2,
    OUTCOME_BLOCKED = 3,
    OUTCOME_LOCAL = 4,
    OUTCOME_FAILED = 5,
    OUTCOME_REJECTED = 6,
    OUTCOME_MALFORMED = 7,
    OUTCOME_CHAOS = 8,
    OUTCOME_REFUSED = 9,
    OUTCOME_DUPLICATE = 10
} query_outcome;

void query_log_close(void);
int query_log_init(sqlite3 *db);
void log_query(const query_outcome outcome, const dns_question *question, const char *detail, const struct sockaddr_in *addr, const uint64_t elapsed, const bool verbose);
void commit_queries(void);
time_t query_log_commit_due(void);

// Totals over every query in the log, split the same way as sql/stats.sql
typedef struct {
    int64_t total;
    int64_t prefetched; // A subset of cached
    int64_t cached;
    int64_t resolved;
    int64_t blocked;
    int64_t local;
    int64_t cache_ns;   // Total response time of cached queries
    int64_t resolve_ns; // Total response time of resolved queries
    int64_t first_timestamp_ms; // When the log starts, 0 if it's empty
} query_log_totals;

int query_log_stats(query_log_totals *out);

#endif // DNS_QUERY_LOG_H
