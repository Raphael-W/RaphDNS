#ifndef DNS_PENDING_H
#define DNS_PENDING_H
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>

#include "packet.h"

#define PENDING_SIZE 1024
#define MAX_SERVERS 13
#define MAX_NS_NAMES 13
#define MAX_CNAMES 8

// A CNAME followed during a lookup, added to the final answer
typedef struct {
    char name[256];
    uint32_t ttl;
    uint16_t rdlength;
    uint8_t rdata[256];
} saved_cname;

// A query that has been sent upstream and is waiting for a reply
typedef struct query {
    bool in_use;
    uint16_t id;               // ID sent upstream (also picks the slot)
    uint16_t client_id;        // ID the client used, restored before replying
    struct sockaddr_in client; // Where to send the reply
    socklen_t client_len;
    size_t client_limit;   // Largest UDP response the client accepts
    dns_question question; // Name currently being looked up
    dns_question original; // Name the client asked for
    time_t expires_at;
    uint64_t start_time;     // When the client's query arrived (monotonic ns), for timing
    bool background_refresh; // Used for refretching popular domains, don't send to client

    char servers[MAX_SERVERS][INET_ADDRSTRLEN];
    int server_count;
    int current;
    int queries_left;
    struct query *parent;

    bool waiting;
    char ns_names[MAX_NS_NAMES][256];
    int ns_count;
    int ns_current;
    char zone[256];

    saved_cname cnames[MAX_CNAMES];
    int cname_count;
} query;

int pending_add(const query *q);
query *pending_find(uint16_t id);
query *pending_find_client(const struct sockaddr_in *client, const uint16_t client_id);
query *pending_find_question(const dns_question *question);
void pending_remove(query *q);
query *pending_next_expired(time_t now);
time_t pending_earliest(void);

#endif // DNS_PENDING_H
