#ifndef DNS_QUERY_LOG_H
#define DNS_QUERY_LOG_H

#include "packet.h"
#include <netinet/in.h>

void close_db(void);
int open_db(const char *filename);
void log_query(const char *colour, const char *status, const dns_question *question, const char *detail, const struct sockaddr_in *addr, const uint64_t elapsed, const bool verbose);
void commit_queries(void);
time_t query_log_commit_due(void);

#endif // DNS_QUERY_LOG_H
