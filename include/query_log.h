#ifndef DNS_QUERY_LOG_H
#define DNS_QUERY_LOG_H

#include "packet.h"
#include <netinet/in.h>

void log_query(const char *colour, const char *status, const dns_question *question, const char *detail, const struct sockaddr_in *addr, const uint64_t elapsed, const bool verbose);

#endif // DNS_QUERY_LOG_H
