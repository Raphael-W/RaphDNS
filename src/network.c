#include "network.h"
#include "blocklist.h"
#include "cache.h"
#include "helpers.h"
#include "local.h"
#include "packet.h"
#include "pending.h"
#include "query_log.h"
#include "chaos.h"
#include "stats.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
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
#define EXPIRING_THRESHOLD 0.1

// Only resolves through this server, so a webpage can check whether its visitor is using it
#define CHECK_NAME "check.raphaelwreford.dev"
#define CHECK_TARGET "raphaelwreford.dev" // Name whose records are given for CHECK_NAME

static bool verbose = false; // Whether to log every query, which costs throughput

static volatile sig_atomic_t stop_requested = 0; // Set by SIGINT/SIGTERM, so the counts can be saved before exiting

// Signal handler for SIGINT/SIGTERM: asks the main loop to stop
static void request_stop(int sig) {
    (void)sig;
    stop_requested = 1;
}

// Saves the popular query counts to the database, logging if it fails
// Commits any pending queries first, as saving the counts needs its own transaction
static void save_query_counts(const popular_counts *qc) {
    commit_queries();
    if (!popular_counts_save(qc)) log_message("WARNING: ", LOG_YELLOW, "Couldn't save query counts");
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

// Renames p's answers that belong to from, so they belong to to instead
static void rename_answers(dns_packet *p, const char *from, const char *to) {
    for (int i = 0; i < p->an_count; i++) {
        if (strcasecmp(p->answers[i].name, from) == 0) strcpy(p->answers[i].name, to);
    }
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

// Returns the earlier of a and b, where 0 means unset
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
static void fail_query(const int sock, pending_query *q, const int rcode, const char *detail) {
    // A failed child lookup fails the whole chain, up to the query the client made
    while (q->parent) {
        pending_query *parent = q->parent;
        pending_remove(q);
        q = parent;
    }

    dns_question question = q->original;
    if (q->alias[0]) strcpy(question.name, q->alias);

    // Blocked CNAMEs also end up here, but they've already been logged
    if (!q->background_refresh && rcode == DNS_RCODE_SERVFAIL) log_query(OUTCOME_FAILED, &question, detail, &q->client, now_nanos() - q->start_time, verbose);

    uint8_t buf[BUF_SIZE];
    const dns_packet p = {.id = q->client_id, .rd = 1, .qd_count = 1, .question = question};
    const int n = make_error(&p, rcode, buf, sizeof buf);
    if (!q->background_refresh && n > 0) { sendto(sock, buf, n, 0, (struct sockaddr *)&q->client, q->client_len); }
    pending_remove(q);
}

// Retries each timed out query on its next server, failing it if that isn't possible
static void expire_pending(cache *c, const int sock, const int sock_up, const time_t now) {
    pending_query *q;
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
static bool reply_is_blocked(const dns_packet *p, blocklist *l) {
    for (int i = 0; i < p->an_count; i++) {
        const dns_record *rec = &p->answers[i];
        char target[256];
        if (rec->type == DNS_TYPE_CNAME &&
            record_rdata_name(rec, target, sizeof target) &&
            blocklist_contains(target, l)) {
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

// Starts resolving the question again to refresh its cache entry, without replying to any client
// Returns whether the first query was sent
static bool start_background_refresh(cache *c, const int sock_up, dns_question *question) {
    pending_query q = {.question = *question, .original = *question, .start_time = now_nanos(), .background_refresh = true};
    int id = pending_add(&q);
    if (id < 0) return false;

    pending_query *pq = pending_find(id);
    uint8_t out[512];
    int out_len;
    char next_ip[INET_ADDRSTRLEN];

    if (resolver_start(c, pq, out, sizeof out, &out_len, next_ip) != RESOLVE_SEND ||
        !send_to_server(sock_up, next_ip, out, out_len)) {
        pending_remove(pq);
        return false;
    }
    return true;
}

// Reads all waiting client packets: answers each query from the cache, or starts resolving it if it isn't cached
static void handle_client(int sock, int sock_up, cache *c, popular_counts *qc, blocklist *bl, local_records *l_records, const config *cfg) {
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

        if (!config_allows(cfg, client.sin_addr)) {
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
            log_query(OUTCOME_REJECTED, NULL, detail, &client, now_nanos() - start_time, verbose);
            continue;
        }

        // Parse DNS packet
        dns_packet packet = {0};
        if (parse_dns_packet(buf, n, &packet) < 0) {
            log_query(OUTCOME_MALFORMED, NULL, "request packet", &client, now_nanos() - start_time, verbose);
            free_dns_packet(&packet);
            continue;
        }

        uint8_t response_buf[BUF_SIZE];
        ssize_t response_length = 0;
        bool prefetch = false;

        // What to look up, which is only different from the client's question for CHECK_NAME
        dns_question lookup = packet.question;
        const bool is_check = strcasecmp(packet.question.name, CHECK_NAME) == 0;
        if (is_check) strcpy(lookup.name, CHECK_TARGET);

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
            log_query(OUTCOME_REJECTED, NULL, detail, &client, now_nanos() - start_time, verbose);
        }

        else if (packet.question.class == DNS_CLASS_CH) {
            dns_packet chaos_reply = {0};
            const chaos_status status = chaos_get_reply(&packet, &chaos_reply);
            if (status == CHAOS_ERROR) response_length = -1;
            else response_length = write_reply(response_buf, client_limit(&packet), chaos_reply);
            free_dns_packet(&chaos_reply);

            if (response_length > 0) {
                if (status == CHAOS_ANSWER) log_query(OUTCOME_CHAOS, &packet.question, NULL, &client, now_nanos() - start_time, verbose);
                if (status == CHAOS_NO_DATA) log_query(OUTCOME_CHAOS, &packet.question, "only TXT supported", &client, now_nanos() - start_time, verbose);
                if (status == CHAOS_REFUSED) log_query(OUTCOME_CHAOS, &packet.question, "unknown chaos name", &client, now_nanos() - start_time, verbose);
            }
        }

        else if (strcasecmp(packet.question.name, "dns.raphaelwreford.dev") == 0 && packet.question.type == DNS_TYPE_TXT) {
            dns_packet reply = {0};
            reply.question = packet.question;
            reply.id = packet.id;
            reply.qr = 1;
            reply.qd_count = 1;
            reply.rd = packet.rd;
            reply.ra = 1;
            reply.aa = 1;

            if (add_txt_answer_record(&packet.question, &reply, "%s", "You are using RaphDNS! :)") < 0) response_length = -1;
            else response_length = write_reply(response_buf, client_limit(&packet), reply);
            free_dns_packet(&reply);

            if (response_length > 0) log_query(OUTCOME_LOCAL, &packet.question, NULL, &client, now_nanos() - start_time, verbose);
        }

        else if (blocklist_contains(packet.question.name, bl)) {
            response_length = make_error(&packet, DNS_RCODE_NXDOMAIN, response_buf, sizeof response_buf);
            log_query(OUTCOME_BLOCKED, &packet.question, NULL, &client, now_nanos() - start_time, verbose);
        }

        else { // Valid request
            dns_packet local_reply = {0};
            const local_status status = local_record_packet(l_records, &packet, &local_reply);

            dns_packet cached = {0};
            bool prefetched = false;

            if (status == LOCAL_NOT_FOUND) {
                popular_counts_increment(qc, &lookup);
            }

            if (status > LOCAL_NOT_FOUND) {
                response_length = write_reply(response_buf, client_limit(&packet), local_reply);
                free_dns_packet(&local_reply);
                if (response_length > 0) {
                    if (status == LOCAL_ANSWER) log_query(OUTCOME_LOCAL, &packet.question, NULL, &client, now_nanos() - start_time, verbose);
                    if (status == LOCAL_NO_DATA) log_query(OUTCOME_LOCAL, &packet.question, "no records of this type", &client, now_nanos() - start_time, verbose);
                    if (status == LOCAL_NXDOMAIN) log_query(OUTCOME_LOCAL, &packet.question, "no such local name", &client, now_nanos() - start_time, verbose);
                }
            }

            else if (status == LOCAL_ERROR) {
                response_length = -1;
            }

            else if (cache_lookup(c, &lookup, &cached, &prefetched, true)) { // Cache exists
                if (is_check) rename_answers(&cached, CHECK_TARGET, packet.question.name);
                dns_packet reply = cached;
                reply.qr = 1;
                reply.id = packet.id;
                reply.question = packet.question;
                reply.qd_count = 1;
                reply.rd = packet.rd;
                reply.ra = 1;
                reply.aa = 0;

                if (cache_lookup_ttl_fraction_remaining(c, &lookup) <= EXPIRING_THRESHOLD && !pending_find_question(&lookup) && packet.rd != 0) { // Expiring soon
                    prefetch = true;
                }
                // Checked here too, as the blocklist may have changed since the entry was saved to the database
                const bool blocked = reply_is_blocked(&cached, bl);
                if (blocked) {
                    prefetch = false;
                    response_length = make_error(&packet, DNS_RCODE_NXDOMAIN, response_buf, sizeof response_buf);
                } else {
                    response_length = write_reply(response_buf, client_limit(&packet), reply);
                }
                free_dns_packet(&cached);
                if (response_length > 0) {
                    if (blocked) {
                        log_query(OUTCOME_BLOCKED, &packet.question, "CNAME", &client, now_nanos() - start_time, verbose);
                    } else if (prefetched) {
                        log_query(OUTCOME_PREFETCHED, &packet.question, "from prefetch", &client, now_nanos() - start_time, verbose);
                    } else {
                        log_query(OUTCOME_ANSWERED, &packet.question, "from cache", &client, now_nanos() - start_time, verbose);
                    }
                }
            } else if (packet.rd == 0) {
                response_length = make_error(&packet, DNS_RCODE_REFUSED, response_buf, sizeof response_buf);
                log_query(OUTCOME_REFUSED, &packet.question, "not cached, RD not set", &client, now_nanos() - start_time, verbose);
            } else if (pending_find_client(&client, packet.id)) {
                log_query(OUTCOME_DUPLICATE, &packet.question, "already resolving", &client, now_nanos() - start_time, verbose);
            } else { // Not cached: start resolving
                pending_query new_query = {.client = client, .client_id = packet.id, .client_len = client_len, .client_limit = client_limit(&packet), .question = lookup, .start_time = start_time};
                if (is_check) strcpy(new_query.alias, packet.question.name);
                int query_id = pending_add(&new_query);

                if (query_id < 0) {
                    response_length = -1;
                } else {
                    pending_query *q = pending_find(query_id);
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
            log_query(OUTCOME_FAILED, &packet.question, "internal error", &client, now_nanos() - start_time, verbose);
            response_length = make_error(&packet, DNS_RCODE_SERVFAIL, response_buf, sizeof response_buf);
        }
        if (response_length > 0) {
            sendto(sock, response_buf, response_length, 0, (struct sockaddr *)&client, client_len);
            if (prefetch) {
                start_background_refresh(c, sock_up, &lookup);
            }
        }
        free_dns_packet(&packet);
    }
}

// Reads all waiting nameserver responses and moves each one's lookup on to its next step
// Replies to the client and caches the result once a lookup is finished
// Sets *popular_rescan when a background refresh finishes, so its new expiry gets scheduled
static void handle_upstream(const int sock_up, const int sock, cache *c, blocklist *bl, bool *popular_rescan) {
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

        pending_query *q = pending_find((uint16_t)(buf[0] << 8 | buf[1]));
        if (!q || !from_server(&from, q->servers[q->current])) continue;

        dns_packet reply = {0};
        if (parse_dns_packet(buf, n, &reply) < 0 ||
            strcasecmp(reply.question.name, q->question.name) != 0 ||
            reply.question.type != q->question.type ||
            reply.question.class != q->question.class) {
            free_dns_packet(&reply);
            continue;
        }

        if (strcmp(reply.question.name, q->question.name) != 0) { // Cases don't match
            log_message("WARNING: ", LOG_YELLOW, "Case mismatch from %s: sent %s, got %s", q->servers[q->current], q->question.name, reply.question.name);
            free_dns_packet(&reply);
            continue;
        }

        if (!q->parent && reply_is_blocked(&reply, bl)) {
            if (!q->background_refresh) {
                log_query(OUTCOME_BLOCKED, &q->original, "CNAME", &q->client, now_nanos() - q->start_time, verbose);
            }
            free_dns_packet(&reply);
            fail_query(sock, q, DNS_RCODE_NXDOMAIN, NULL);
            continue;
        }

        const bool cacheable = reply.rcode == DNS_RCODE_NOERROR || reply.rcode == DNS_RCODE_NXDOMAIN;
        if (cacheable) cache_insert(c, &reply, q->zone, q->background_refresh);

        uint8_t out[512];
        int out_len;
        char next_ip[INET_ADDRSTRLEN];
        const resolver_step step = resolver_on_response(c, &q, &reply, out, sizeof out, &out_len, next_ip);

        if (step == RESOLVE_SEND) send_to_server(sock_up, next_ip, out, out_len);

        // The end of a CNAME chain can come from the cache, so it hasn't been checked yet
        else if (step == RESOLVE_DONE && reply_is_blocked(&reply, bl)) {
            if (!q->background_refresh) {
                log_query(OUTCOME_BLOCKED, &q->original, "CNAME", &q->client, now_nanos() - q->start_time, verbose);
            }
            fail_query(sock, q, DNS_RCODE_NXDOMAIN, NULL);
        }

        else if (step == RESOLVE_DONE) {
            resolver_add_cnames(q, &reply);
            if (q->alias[0]) {
                rename_answers(&reply, q->original.name, q->alias);
                strcpy(reply.question.name, q->alias);
            }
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
                    log_query(OUTCOME_FAILED, &reply.question, "couldn't build reply", &client, elapsed, verbose);
                } else if (cacheable) {
                    log_query(OUTCOME_RESOLVED, &reply.question, NULL, &client, elapsed, verbose);
                } else {
                    char detail[16];
                    snprintf(detail, sizeof detail, "rcode %d", reply.rcode);
                    log_query(OUTCOME_FAILED, &reply.question, detail, &client, elapsed, verbose);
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
static time_t popular_refetch_expiring(popular_heap *h, cache *c, int sock_up) {
    time_t earliest_expiry = 0;
    for (size_t i = 0; i < h->entry_count; i++) {
        popular_question_entry *e = h->questions[i];
        const time_t expiry = cache_lookup_expiry(c, &e->question);
        if (expiry - now_seconds() <= REFETCH_THRESHOLD_SECS) {
            if (e->refetched_expiry != expiry && !pending_find_question(&e->question)) {
                if (start_background_refresh(c, sock_up, &e->question)) {
                    e->refetched_expiry = expiry;
                }
            }
        } else earliest_expiry = earliest(earliest_expiry, expiry - REFETCH_THRESHOLD_SECS);
    }
    return earliest_expiry;
}

// Creates both sockets, then polls them forever, handling queries, responses and timeouts
// Returns 1 if a socket can't be opened
int network_listen(const config *cfg, blocklist *bl, local_records *l_records) {
    verbose = cfg->verbose;
    set_start_time();

    cache c = cache_create(8);
    if (c.bucket_count == 0) {
        fprintf(stderr, "Failed to allocate cache\n");
        return 1;
    }

    if (cache_load(&c) < 0) {
        log_message("ERROR: ", LOG_YELLOW, "%s", "Failed to load saved cache");
    }

    popular_counts qc = popular_counts_create(8);
    if (qc.bucket_count == 0) {
        fprintf(stderr, "Failed to allocate query count\n");
        return 1;
    }

    const int loaded = popular_counts_load(&qc, POPULAR_HALF_LIFE);
    if (loaded < 0) log_message("WARNING: ", LOG_YELLOW, "Couldn't load query counts");

    popular_heap h = popular_heap_create(POPULAR_CAPACITY);
    if (h.capacity == 0) {
        fprintf(stderr, "Failed to allocate popular heap\n");
        return 1;
    }
    time_t last_popular_refresh = 0;
    time_t popular_earliest_expiry = 0; // 0 means nothing scheduled
    bool popular_rescan = false;        // Set when the popular expiries may have changed

    const int sock = open_listener(cfg->port, cfg->interface);
    if (sock < 0) return 1;

    const int sock_up = open_upstream();
    if (sock_up < 0) {
        close(sock);
        return 1;
    }

    struct pollfd fds[2] = {
        {.fd = sock, .events = POLLIN},
        {.fd = sock_up, .events = POLLIN}};

    // No SA_RESTART, so poll returns early with EINTR when one of these arrives
    struct sigaction stop_action = {.sa_handler = request_stop};
    sigemptyset(&stop_action.sa_mask);
    sigaction(SIGINT, &stop_action, NULL);
    sigaction(SIGTERM, &stop_action, NULL);

    printf("Listening on %s:%d\n", cfg->interface, cfg->port);

    while (!stop_requested) {
        const time_t next_refresh = last_popular_refresh + POPULAR_REFRESH_INTERVAL;
        time_t commit_due = query_log_commit_due();
        time_t next = earliest(pending_earliest(), earliest(next_refresh, earliest(popular_earliest_expiry, commit_due)));

        const time_t wait = next - now_seconds();
        const int timeout_ms = wait > 0 ? (int)(wait * 1000) : 0;

        if (poll(fds, 2, timeout_ms) < 0) {
            if (errno != EINTR) perror("poll");
            continue;
        }

        if (fds[0].revents & POLLIN) handle_client(sock, sock_up, &c, &qc, bl, l_records, cfg);
        if (fds[1].revents & POLLIN) handle_upstream(sock_up, sock, &c, bl, &popular_rescan);
        if (now_seconds() >= next_refresh) {
            popular_refresh(&c, &qc, &h, DECAY_FACTOR);
            last_popular_refresh = now_seconds();
            popular_rescan = true;
            save_query_counts(&qc);
        }

        if (popular_rescan || (popular_earliest_expiry && now_seconds() >= popular_earliest_expiry)) {
            popular_rescan = false;
            popular_earliest_expiry = popular_refetch_expiring(&h, &c, sock_up);
        }

        if (commit_due != 0 && now_seconds() >= commit_due) {
            commit_queries();
        }

        expire_pending(&c, sock, sock_up, now_seconds());
    }

    save_query_counts(&qc); // Also commits any pending queries, which has to happen before cache_save
    if (!cache_save(&c)) {
        log_message("ERROR: ", LOG_YELLOW, "%s", "Failed to save cache to disk");
    }
    close(sock);
    close(sock_up);
    free(h.questions);
    popular_counts_free(&qc);
    cache_free(&c);
    return 0;
}
