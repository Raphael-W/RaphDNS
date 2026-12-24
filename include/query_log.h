#ifndef DNS_QUERY_LOG_H
#define DNS_QUERY_LOG_H

#include "packet.h"
#include <netinet/in.h>
#include <sqlite3.h>

void query_log_close(void);
int query_log_init(sqlite3 *db);
void log_query(const char *colour, const char *status, const dns_question *question, const char *detail, const struct sockaddr_in *addr, const uint64_t elapsed, const bool verbose);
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
    double avg_cache_ns;
    double avg_resolve_ns;
    int64_t first_timestamp_ms; // When the log starts, 0 if it's empty
} query_log_totals;

int query_log_stats(query_log_totals *out);

#endif // DNS_QUERY_LOG_H
