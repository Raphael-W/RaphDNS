#ifndef DNS_NETWORK_H
#define DNS_NETWORK_H

#include <stdbool.h>

#include "blocklist.h"
#include "local.h"

#define QUERY_TIMEOUT_SECONDS 2

int network_listen(int port, const char *ip, list *blocklist, local_records *l_records, const char *counts_path, bool log_queries, const bool allow_all_clients);

#endif // DNS_NETWORK_H
