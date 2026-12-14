#include "network.h"
#include "blocklist.h"
#include "cache.h"
#include "helpers.h"
#include "local.h"
#include "packet.h"
#include "pending.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "popular.h"
#include "resolver.h"

#define BUF_SIZE 4096
#define POPULAR_REFRESH_INTERVAL 600
#define POPULAR_HALF_LIFE 86400
#define DECAY_FACTOR pow(0.5, ((double)POPULAR_REFRESH_INTERVAL / POPULAR_HALF_LIFE))
#define POPULAR_CAPACITY 300
#define REFETCH_THRESHOLD_SECS 5

static bool verbose = false; // Whether to log every query, which costs throughput

static volatile sig_atomic_t stop_requested = 0; // Set by SIGINT/SIGTERM, so the counts can be saved before exiting

static void request_stop(int sig) {
    (void)sig;
    stop_requested = 1;
}

// Saves the popular query counts to path, logging if it fails
static void save_query_counts(const query_counts *qc, const char *path) {
    if (!query_counts_save(qc, path)) log_message("WARNING: ", LOG_YELLOW, "Couldn't save query counts to %s", path);
}

static bool subnet_contains(struct in_addr ip, struct in_addr network, int prefix_len) {
    if (prefix_len < 0 || prefix_len > 32) return false;
    if (prefix_len == 0) return true;
    uint32_t mask = htonl(UINT32_MAX << (32 - prefix_len));
    return (ip.s_addr & mask) == (network.s_addr & mask);
}

static bool is_private_client(struct in_addr client) {
    struct in_addr net;
    inet_pton(AF_INET, "10.0.0.0", &net);
    const bool in_10_range = subnet_contains(client, net, 8);
    inet_pton(AF_INET, "172.16.0.0", &net);
    const bool in_172_range = subnet_contains(client, net, 12);
    inet_pton(AF_INET, "192.168.0.0", &net);
    const bool in_192_range = subnet_contains(client, net, 16);
    inet_pton(AF_INET, "127.0.0.0", &net);
    const bool loopback = subnet_contains(client, net, 8);

    return in_10_range || in_172_range || in_192_range || loopback;
}

// Returns the name of a DNS type, for logging
static const char *dns_type_name(const uint16_t type) {
    switch (type) {
    case DNS_TYPE_A:
        return "A";
    case DNS_TYPE_NS:
        return "NS";
    case DNS_TYPE_CNAME:
        return "CNAME";
    case DNS_TYPE_SOA:
        return "SOA";
    case DNS_TYPE_PTR:
        return "PTR";
    case DNS_TYPE_MX:
        return "MX";
    case DNS_TYPE_TXT:
        return "TXT";
    case DNS_TYPE_AAAA:
        return "AAAA";
    case DNS_TYPE_SRV:
        return "SRV";
    case DNS_TYPE_OPT:
        return "OPT";
    case DNS_TYPE_SVCB:
        return "SVCB";
    case DNS_TYPE_HTTPS:
        return "HTTPS";
    case DNS_TYPE_ANY:
        return "ANY";
    default: {
        static char buf[12];
        snprintf(buf, sizeof buf, "TYPE%u", type);
        return buf;
    }
    }
}

// Formats a duration in nanoseconds into out, e.g. "28 us" or "142 ms"
// ASCII units only, as printf width counts bytes and a multi-byte char would misalign the column
static void format_duration(const uint64_t ns, char *out, const size_t len) {
    if (ns < 1000) snprintf(out, len, "%llu ns", (unsigned long long)ns);
    else if (ns < 1000000) snprintf(out, len, "%llu us", (unsigned long long)(ns / 1000));
    else if (ns < 1000000000) snprintf(out, len, "%llu ms", (unsigned long long)(ns / 1000000));
    else snprintf(out, len, "%llu s", (unsigned long long)(ns / 1000000000));
}

// TEMP PREFETCH STATS: counts client query outcomes, to measure how much traffic prefetching serves. Remove after testing
static struct {
    unsigned long total, prefetch, cache, resolved, local, blocked, other, refetches;
} temp_stats;

// TEMP PREFETCH STATS: tallies one client query outcome, from the same status and detail that get logged
static void temp_stats_count(const char *status, const char *detail) {
    temp_stats.total++;
    if (strcmp(status, "Answered") == 0) {
        if (detail && strcmp(detail, "from prefetch") == 0) temp_stats.prefetch++;
        else temp_stats.cache++;
    }
    else if (strcmp(status, "Resolved") == 0) temp_stats.resolved++;
    else if (strcmp(status, "Local") == 0) temp_stats.local++;
    else if (strcmp(status, "Blocked") == 0) temp_stats.blocked++;
    else temp_stats.other++;
}

// TEMP PREFETCH STATS: prints the totals so far, as counts and percentages of all client queries
static void temp_stats_print(void) {
    const double t = temp_stats.total ? (double)temp_stats.total : 1;
    log_message("STATS: ", LOG_GREEN,
                "%lu queries | prefetch %lu (%.1f%%) | cache %lu (%.1f%%) | resolved %lu (%.1f%%) | "
                "local %lu (%.1f%%) | blocked %lu (%.1f%%) | other %lu (%.1f%%) | refetches sent %lu",
                temp_stats.total,
                temp_stats.prefetch, 100 * temp_stats.prefetch / t,
                temp_stats.cache, 100 * temp_stats.cache / t,
                temp_stats.resolved, 100 * temp_stats.resolved / t,
                temp_stats.local, 100 * temp_stats.local / t,
                temp_stats.blocked, 100 * temp_stats.blocked / t,
                temp_stats.other, 100 * temp_stats.other / t,
                temp_stats.refetches);
}

// Logs the outcome of a query, if verbose, with how long it took in a fixed-width column after the timestamp
// Nothing depends on the terminal width, so lines stay aligned when the window is resized or output is redirected
// question can be NULL if there isn't a usable one, and detail can be NULL if there's nothing to add
static void log_query(const char *colour, const char *status, const dns_question *question, const char *detail, const struct sockaddr_in *addr, const uint64_t elapsed) {
    temp_stats_count(status, detail); // TEMP PREFETCH STATS
    if (!verbose) return;
    const char *type = question ? dns_type_name(question->type) : "-";
    const char *name = question ? question->name : "";
    // Details beside a question are bracketed, e.g. "example.com (from cache)"
    const bool bracket = question && detail;

    char timestamp[32];
    log_timestamp(timestamp, sizeof timestamp);

    // Right-aligned to the widest duration ("999 ms"), so the columns after it line up
    char dur[16];
    format_duration(elapsed, dur, sizeof dur);
    char client_address[INET_ADDRSTRLEN];
    const char* success = inet_ntop(AF_INET, &addr->sin_addr, client_address, INET_ADDRSTRLEN);
    if (!success) strcpy(client_address, "");

    char prefix[96];
    snprintf(prefix, sizeof prefix, "%s%6s  %-15s  ", timestamp, dur, client_address);

    log_message(prefix, colour, "%-9s %-7s %s%s%s%s", status, type, name,
                bracket ? " (" : "", detail ? detail : "", bracket ? ")" : "");
}

// Writes an error response to the query into out, with the given rcode
// Returns the response's length in bytes, or -1 on failure
static int make_error(const dns_packet *query, const uint8_t rcode, uint8_t *out, const size_t out_size) {
    dns_packet fail = *query;
    fail.qr = 1;
    fail.ra = 1;
    fail.aa = 0;
    fail.qd_count = 1;
    fail.rcode = rcode;
    fail.an_count = fail.ns_count = fail.ar_count = 0;
    return create_dns_packet(out, out_size, &fail);
}

// SOCKET SETUP
// Returns a new UDP socket, or -1 on failure
// Non-blocking, so reads return EAGAIN instead of waiting when nothing has arrived
static int udp_socket(void) {
    const int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        perror("socket");
        return -1;
    }

    if (fcntl(sock, F_SETFL, O_NONBLOCK) < 0) {
        perror("fcntl");
        close(sock);
        return -1;
    }
    return sock;
}

static time_t earliest(time_t a, time_t b) {
    if (!a) return b;
    if (!b) return a;
    return a > b ? b : a;
}

// Fills out with ip:port. Returns false if ip isn't a valid IPv4 address
static bool make_addr(const char *ip, int port, struct sockaddr_in *out) {
    memset(out, 0, sizeof *out);
    out->sin_family = AF_INET;
    out->sin_port = htons(port); // network byte order
    return inet_pton(AF_INET, ip, &out->sin_addr) == 1;
}

// Returns the socket that clients send queries to, bound to 127.0.0.1:port, or -1 on failure
static int open_listener(const int port, const char *ip) {
    const int sock = udp_socket();
    if (sock < 0) return -1;

    // Allows server to be restarted without waiting for the port to free up
    const int yes = 1;
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);

    struct sockaddr_in addr;
    make_addr(ip, port, &addr);
    if (bind(sock, (struct sockaddr *)&addr, sizeof addr) < 0) {
        perror("bind");
        close(sock);
        return -1;
    }
    return sock;
}

// Returns the socket for querying nameservers, or -1 on failure
static int open_upstream() {
    return udp_socket();
}

// Sends a packet to ip:53. Returns a success bool
static bool send_to_server(const int sock, const char *ip, const uint8_t *packet, const int len) {
    struct sockaddr_in server;
    if (!make_addr(ip, 53, &server)) return false;
    return sendto(sock, packet, len, 0, (struct sockaddr *)&server, sizeof server) >= 0;
}

// Sends SERVFAIL to the client and removes the query and any parent queries from pending
static void fail_query(const int sock, query *q, const int rcode, const char *detail) {
    // A failed child lookup fails the whole chain, up to the query the client made
    while (q->parent) {
        query *parent = q->parent;
        pending_remove(q);
        q = parent;
    }

    // Blocked CNAMEs also end up here, but they've already been logged
    if (!q->background_refresh && rcode == DNS_RCODE_SERVFAIL) log_query(LOG_YELLOW, "Failed", &q->original, detail, &q->client, now_nanos() - q->start_time);

    uint8_t buf[BUF_SIZE];
    const dns_packet p = {.id = q->client_id, .rd = 1, .qd_count = 1, .question = q->original};
    const int n = make_error(&p, rcode, buf, sizeof buf);
    if (!q->background_refresh && n > 0) { sendto(sock, buf, n, 0, (struct sockaddr *)&q->client, q->client_len); }
    pending_remove(q);
}

// Retries each timed out query on its next server, failing it if that isn't possible
static void expire_pending(cache *c, const int sock, const int sock_up, const time_t now) {
    query *q;
    while ((q = pending_next_expired(now))) {
        uint8_t out[512];
        int out_len;
        char next_ip[INET_ADDRSTRLEN];

        if (resolver_on_timeout(c, &q, out, sizeof out, &out_len, next_ip) != RESOLVE_SEND ||
            !send_to_server(sock_up, next_ip, out, out_len)) {
            fail_query(sock, q, DNS_RCODE_SERVFAIL, "timed out");
        }
    }
}

// Returns whether the from address is ip:53
static bool from_server(const struct sockaddr_in *from, const char *ip) {
    struct sockaddr_in expected;
    return make_addr(ip, 53, &expected) &&
           from->sin_addr.s_addr == expected.sin_addr.s_addr &&
           from->sin_port == expected.sin_port;
}

// Returns whether any CNAME in the reply's answers points to a blocked domain
static bool reply_is_blocked(const dns_packet *p, list *l) {
    for (int i = 0; i < p->an_count; i++) {
        const dns_record *rec = &p->answers[i];
        char target[256];
        if (rec->type == DNS_TYPE_CNAME &&
            record_rdata_name(rec, target, sizeof target) &&
            list_blocks(target, l)) {
            return true;
        }
    }
    return false;
}

// Strips the OPT record from p
static void strip_opt(dns_packet *p) {
    int kept = 0;
    for (int i = 0; i < p->ar_count; i++) {
        if (p->additional[i].type == DNS_TYPE_OPT) free(p->additional[i].rdata);
        else p->additional[kept++] = p->additional[i];
    }
    p->ar_count = kept;
}

// The largest UDP response the client accepts: 512 unless its OPT record says otherwise
static size_t client_limit(const dns_packet *p) {
    for (int i = 0; i < p->ar_count; i++) {
        if (p->additional[i].type != DNS_TYPE_OPT) continue;
        const size_t size = p->additional[i].class;

        if (size < 512) return 512;
        if (size > BUF_SIZE) return BUF_SIZE;
        return size;
    }
    return 512;
}

// Writes reply into out, up to limit bytes. If it doesn't fit, writes an empty reply with the TC flag set instead
// Returns the length in bytes, or -1 on failure
static int write_reply(uint8_t *out, const size_t limit, dns_packet reply) {
    int len = create_dns_packet(out, limit, &reply);
    if (len >= 0) return len;

    reply.ar_count = 0;
    len = create_dns_packet(out, limit, &reply);
    if (len >= 0) return len;

    if (reply.an_count > 0) reply.ns_count = 0;
    len = create_dns_packet(out, limit, &reply);
    if (len >= 0) return len;

    reply.tc = 1;
    reply.an_count = reply.ns_count = reply.ar_count = 0;
    return create_dns_packet(out, limit, &reply);
}

// Reads all waiting client packets: answers each query from the cache, or starts resolving it if it isn't cached
static void handle_client(int sock, int sock_up, cache *c, query_counts *qc, list *blocklist, local_records *l_records, const bool allow_all_clients) {
    // Fetches all packets until EAGAIN (no more to fetch)
    for (;;) {
        uint8_t buf[BUF_SIZE];

        struct sockaddr_in client;
        socklen_t client_len = sizeof client;

        // Receive packet and store in buf
        ssize_t n = recvfrom(sock, buf, sizeof buf, 0, (struct sockaddr *)&client, &client_len);
        uint64_t start_time = now_nanos();
        if (n < 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK) perror("recvfrom");
            break;
        }

        if (!allow_all_clients && !is_private_client(client.sin_addr)) {
            continue;
        }

        // Only standard queries are supported.
        // Checked before parsing as other opcodes don't necessarily have a normal question
        if (n >= 12 && !(buf[2] & 0x80) && ((buf[2] >> 3) & 0x0F) != DNS_OPCODE_QUERY) {
            uint8_t response[12] = {0};
            response[0] = buf[0]; // ID
            response[1] = buf[1];
            response[2] = 0x80 | (buf[2] & 0x79);  // QR=1, keeping opcode and RD
            response[3] = 0x80 | DNS_RCODE_NOTIMP; // RA=1, plus the rcode
            sendto(sock, response, sizeof response, 0, (struct sockaddr *)&client, client_len);

            char detail[32];
            snprintf(detail, sizeof detail, "unsupported opcode %d", (buf[2] >> 3) & 0x0F);
            log_query(LOG_YELLOW, "Rejected", NULL, detail, &client, now_nanos() - start_time);
            continue;
        }

        // Parse DNS packet
        dns_packet packet = {0};
        if (parse_dns_packet(buf, n, &packet) < 0) {
            log_query(LOG_YELLOW, "Malformed", NULL, "request packet", &client, now_nanos() - start_time);
            free_dns_packet(&packet);
            continue;
        }

        uint8_t response_buf[BUF_SIZE];
        ssize_t response_length = 0;

        // Ignore packets marked as responses
        if (packet.qr == 1) {
            free_dns_packet(&packet);
            continue;
        }

        // There should only ever be one question (despite what the existence of qd_count may suggest)
        if (packet.qd_count != 1) {
            response_length = make_error(&packet, DNS_RCODE_FORMERR, response_buf, sizeof response_buf);

            char detail[32];
            snprintf(detail, sizeof detail, "%u questions", packet.qd_count);
            log_query(LOG_YELLOW, "Rejected", NULL, detail, &client, now_nanos() - start_time);
        }

        else if (list_blocks(packet.question.name, blocklist)) {
            response_length = make_error(&packet, DNS_RCODE_NXDOMAIN, response_buf, sizeof response_buf);
            log_query(LOG_RED, "Blocked", &packet.question, NULL, &client, now_nanos() - start_time);
        }

        else { // Valid request
            dns_packet local_reply = {0};
            const local_status status = local_record_packet(l_records, &packet, &local_reply);

            dns_packet cached = {0};
            bool prefetched = false;

            if (status == LOCAL_NOT_FOUND) {
                query_counts_increment(qc, &packet.question);
            }

            if (status > LOCAL_NOT_FOUND) {
                response_length = write_reply(response_buf, client_limit(&packet), local_reply);
                free_dns_packet(&local_reply);
                if (response_length > 0) {
                    if (status == LOCAL_ANSWER) log_query(LOG_GREEN, "Local", &packet.question, NULL, &client, now_nanos() - start_time);
                    if (status == LOCAL_NO_DATA) log_query(LOG_YELLOW, "Local", &packet.question, "no records of this type", &client, now_nanos() - start_time);
                    if (status == LOCAL_NXDOMAIN) log_query(LOG_YELLOW, "Local", &packet.question, "no such local name", &client, now_nanos() - start_time);
                }
            }

            else if (status == LOCAL_ERROR) {
                response_length = -1;
            }

            else if (cache_lookup(c, &packet.question, &cached, &prefetched, true)) { // Cache exists
                dns_packet reply = cached;
                reply.qr = 1;
                reply.id = packet.id;
                reply.question = packet.question;
                reply.qd_count = 1;
                reply.rd = packet.rd;
                reply.ra = 1;
                reply.aa = 0;
                response_length = write_reply(response_buf, client_limit(&packet), reply);
                free_dns_packet(&cached);
                if (response_length > 0) log_query(LOG_GREEN, "Answered", &packet.question, prefetched ? "from prefetch" : "from cache", &client, now_nanos() - start_time);
            } else if (packet.rd == 0) {
                response_length = make_error(&packet, DNS_RCODE_REFUSED, response_buf, sizeof response_buf);
                log_query(LOG_YELLOW, "Refused", &packet.question, "not cached, RD not set", &client, now_nanos() - start_time);
            } else if (pending_find_client(&client, packet.id)) {
                log_query(LOG_YELLOW, "Duplicate", &packet.question, "already resolving", &client, now_nanos() - start_time);
            } else { // Not cached: start resolving
                query new_query = {.client = client, .client_id = packet.id, .client_len = client_len, .client_limit = client_limit(&packet), .question = packet.question, .start_time = start_time};
                int query_id = pending_add(&new_query);

                if (query_id < 0) {
                    response_length = -1;
                } else {
                    query *q = pending_find(query_id);
                    uint8_t out[512];
                    int out_len;
                    char next_ip[INET_ADDRSTRLEN];

                    if (resolver_start(c, q, out, sizeof out, &out_len, next_ip) != RESOLVE_SEND ||
                        !send_to_server(sock_up, next_ip, out, out_len)) {
                        pending_remove(q);
                        response_length = -1;
                    }
                }
            }
        }

        if (response_length < 0) {
            log_query(LOG_YELLOW, "Failed", &packet.question, "internal error", &client, now_nanos() - start_time);
            response_length = make_error(&packet, DNS_RCODE_SERVFAIL, response_buf, sizeof response_buf);
        }
        if (response_length > 0) {
            sendto(sock, response_buf, response_length, 0, (struct sockaddr *)&client, client_len);
        }
        free_dns_packet(&packet);
    }
}

// Reads all waiting nameserver responses and moves each one's lookup on to its next step
// Replies to the client and caches the result once a lookup is finished
// Sets *popular_rescan when a background refresh finishes, so its new expiry gets scheduled
static void handle_upstream(const int sock_up, const int sock, cache *c, list *blocklist, bool *popular_rescan) {
    // Fetches until EAGAIN (no more to fetch)
    for (;;) {
        uint8_t buf[BUF_SIZE];
        struct sockaddr_in from;
        socklen_t from_len = sizeof from;

        const ssize_t n = recvfrom(sock_up, buf, sizeof buf, 0, (struct sockaddr *)&from, &from_len);
        if (n < 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK) perror("recv");
            break;
        }
        if (n < 12) continue; // too short for a DNS header

        query *q = pending_find((uint16_t)(buf[0] << 8 | buf[1]));
        if (!q || !from_server(&from, q->servers[q->current])) continue;

        dns_packet reply = {0};
        if (parse_dns_packet(buf, n, &reply) < 0 ||
            strcasecmp(reply.question.name, q->question.name) != 0 ||
            reply.question.type != q->question.type ||
            reply.question.class != q->question.class) {
            free_dns_packet(&reply);
            continue;
        }

        if (!q->parent && reply_is_blocked(&reply, blocklist)) {
            if (!q->background_refresh) log_query(LOG_RED, "Blocked", &q->original, "CNAME", &q->client, now_nanos() - q->start_time);
            free_dns_packet(&reply);
            fail_query(sock, q, DNS_RCODE_NXDOMAIN, NULL);
            continue;
        }

        const bool cacheable = reply.rcode == DNS_RCODE_NOERROR || reply.rcode == DNS_RCODE_NXDOMAIN;
        if (cacheable) cache_insert(c, &reply, q->zone, q->background_refresh);

        uint8_t out[512];
        int out_len;
        char next_ip[INET_ADDRSTRLEN];
        const resolve_step step = resolver_on_response(c, &q, &reply, out, sizeof out, &out_len, next_ip);

        if (step == RESOLVE_SEND) send_to_server(sock_up, next_ip, out, out_len);

        else if (step == RESOLVE_DONE) {
            resolver_add_cnames(q, &reply);
            strip_opt(&reply);
            reply.id = q->client_id;
            reply.rd = 1;
            reply.ra = 1;
            reply.aa = 0;
            const int reply_len = write_reply(buf, q->client_limit, reply);
            if (!q->background_refresh && reply_len > 0) sendto(sock, buf, reply_len, 0, (struct sockaddr *)&q->client, q->client_len);
            const uint64_t elapsed = now_nanos() - q->start_time;  // Captured before pending_remove frees the slot
            const bool background_refresh = q->background_refresh; // Captured before pending_remove frees the slot
            const dns_question original = q->original;
            const struct sockaddr_in client = q->client;
            pending_remove(q);

            // Only rescan if the refresh left a usable cache entry, otherwise the rescan would refetch it straight away
            if (background_refresh && cache_lookup_expiry(c, &original) - now_seconds() >= REFETCH_THRESHOLD_SECS) {
                *popular_rescan = true;
            }

            // Log the outcome of the query
            if (!background_refresh) {
                if (reply_len <= 0) {
                    log_query(LOG_YELLOW, "Failed", &reply.question, "couldn't build reply", &client, elapsed);
                } else if (cacheable) {
                    log_query(LOG_GREEN, "Resolved", &reply.question, NULL, &client, elapsed);
                } else {
                    char detail[16];
                    snprintf(detail, sizeof detail, "rcode %d", reply.rcode);
                    log_query(LOG_YELLOW, "Failed", &reply.question, detail, &client, elapsed);
                }
            }
        }

        else {
            fail_query(sock, q, DNS_RCODE_SERVFAIL, "no usable reply");
        }

        free_dns_packet(&reply);
    }
}

// Starts a background refresh for each popular name about to expire, unless one was already sent for its current expiry
// A refresh that succeeds moves the expiry on, while one that fails leaves it, so a failing name isn't retried every rescan
// Returns the earliest time another refresh will be due, or 0 if none are
static time_t popular_refetch_expiring(heap *h, cache *c, int up_sock) {
    time_t earliest_expiry = 0;
    for (size_t i = 0; i < h->entry_count; i++) {
        question_entry *e = h->questions[i];
        const time_t expiry = cache_lookup_expiry(c, &e->question);
        if (expiry - now_seconds() <= REFETCH_THRESHOLD_SECS) {
            if (e->refetched_expiry != expiry && !pending_find_question(&e->question)) {
                query q = {.question = e->question, .original = e->question, .start_time = now_nanos(), .background_refresh = true};
                int id = pending_add(&q);
                if (id >= 0) {
                    query *pq = pending_find(id);
                    uint8_t out[512];
                    int out_len;
                    char next_ip[INET_ADDRSTRLEN];

                    if (resolver_start(c, pq, out, sizeof out, &out_len, next_ip) != RESOLVE_SEND ||
                        !send_to_server(up_sock, next_ip, out, out_len)) {
                        pending_remove(pq);
                    } else {
                        e->refetched_expiry = expiry;
                        temp_stats.refetches++; // TEMP PREFETCH STATS
                    }
                }
            }
        } else earliest_expiry = earliest(earliest_expiry, expiry - REFETCH_THRESHOLD_SECS);
    }
    return earliest_expiry;
}

// Creates both sockets, then polls them forever, handling queries, responses and timeouts
// Returns 1 if a socket can't be opened
int network_listen(const int port, const char *ip, list *blocklist, local_records *l_records, const char *counts_path, const bool log_queries, const bool allow_all_clients) {
    verbose = log_queries;

    cache c = cache_create(8);
    if (c.bucket_count == 0) {
        fprintf(stderr, "Failed to allocate cache\n");
        return 1;
    }

    query_counts qc = query_counts_create(8);
    if (qc.bucket_count == 0) {
        fprintf(stderr, "Failed to allocate query count\n");
        return 1;
    }

    const int loaded = query_counts_load(&qc, counts_path, POPULAR_HALF_LIFE);
    if (loaded < 0) log_message("WARNING: ", LOG_YELLOW, "Couldn't read query counts from %s", counts_path);

    heap h = heap_create(POPULAR_CAPACITY);
    if (h.capacity == 0) {
        fprintf(stderr, "Failed to allocate popular heap\n");
        return 1;
    }
    time_t last_popular_refresh = 0;
    time_t popular_earliest_expiry = 0; // 0 means nothing scheduled
    bool popular_rescan = false;        // Set when the popular expiries may have changed

    const int sock = open_listener(port, ip);
    if (sock < 0) return 1;

    const int up_sock = open_upstream();
    if (up_sock < 0) {
        close(sock);
        return 1;
    }

    struct pollfd fds[2] = {
        {.fd = sock, .events = POLLIN},
        {.fd = up_sock, .events = POLLIN}};

    // No SA_RESTART, so poll returns early with EINTR when one of these arrives
    struct sigaction stop_action = {.sa_handler = request_stop};
    sigemptyset(&stop_action.sa_mask);
    sigaction(SIGINT, &stop_action, NULL);
    sigaction(SIGTERM, &stop_action, NULL);

    printf("Listening on %s:%d\n", ip, port);

    while (!stop_requested) {
        const time_t next_refresh = last_popular_refresh + POPULAR_REFRESH_INTERVAL;
        time_t next = earliest(pending_earliest(), earliest(next_refresh, popular_earliest_expiry));

        const time_t wait = next - now_seconds();
        const int timeout_ms = wait > 0 ? (int)(wait * 1000) : 0;

        if (poll(fds, 2, timeout_ms) < 0) {
            if (errno != EINTR) perror("poll");
            continue;
        }

        if (fds[0].revents & POLLIN) handle_client(sock, up_sock, &c, &qc, blocklist, l_records, allow_all_clients);
        if (fds[1].revents & POLLIN) handle_upstream(up_sock, sock, &c, blocklist, &popular_rescan);
        if (now_seconds() >= next_refresh) {
            popular_refresh(&c, &qc, &h, DECAY_FACTOR);
            last_popular_refresh = now_seconds();
            popular_rescan = true;
            save_query_counts(&qc, counts_path);
            temp_stats_print(); // TEMP PREFETCH STATS
        }

        if (popular_rescan || (popular_earliest_expiry && now_seconds() >= popular_earliest_expiry)) {
            popular_rescan = false;
            popular_earliest_expiry = popular_refetch_expiring(&h, &c, up_sock);
        }

        expire_pending(&c, sock, up_sock, now_seconds());
    }

    save_query_counts(&qc, counts_path);
    temp_stats_print(); // TEMP PREFETCH STATS
    close(sock);
    close(up_sock);
    free(h.questions);
    query_counts_free(&qc);
    cache_free(&c);
    return 0;
}
