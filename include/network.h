#ifndef DNS_NETWORK_H
#define DNS_NETWORK_H

#include <stdbool.h>

#include "blocklist.h"
#include "config.h"
#include "local.h"

#define QUERY_TIMEOUT_SECONDS 2

int network_listen(const config *cfg, list *blocklist, local_records *l_records);

#endif // DNS_NETWORK_H
