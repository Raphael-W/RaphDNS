// network.c's only public function runs the server loop, so its helpers are static.
// Including the source gives this test access to them; dnscore's copy of network.o is never linked in,
// as nothing here needs a symbol from it
// Its recvfrom calls go through test_recvfrom, so a test can stand in for a nameserver without binding port 53
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

static in_port_t fake_server_port; // In network byte order, or 0 for none

// Like recvfrom, but packets from fake_server_port look like they came from port 53
static ssize_t test_recvfrom(const int sock, void *buf, const size_t len, const int flags, struct sockaddr *from, socklen_t *from_len) {
    const ssize_t n = recvfrom(sock, buf, len, flags, from, from_len);
    struct sockaddr_in *in = (struct sockaddr_in *)from;
    if (n >= 0 && fake_server_port && in->sin_port == fake_server_port) in->sin_port = htons(53);
    return n;
}

#define recvfrom test_recvfrom
#include "../src/network.c"
#undef recvfrom

#include "harness.h"

#include <limits.h>

// FIXTURES
static const uint8_t ADS_EXAMPLE_COM[] = {3, 'a', 'd', 's', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0};
static const uint8_t CDN_EXAMPLE_NET[] = {3, 'c', 'd', 'n', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'n', 'e', 't', 0};
static uint8_t IP[] = {93, 184, 215, 14};
static uint8_t BIG_RDATA[400];

static dns_record record(const char *name, const uint16_t type, uint8_t *rdata, const uint16_t rdlength) {
    dns_record r = {.type = type, .class = DNS_CLASS_IN, .ttl = 300, .rdlength = rdlength, .rdata = rdata};
    strncpy(r.name, name, sizeof r.name - 1);
    return r;
}

static dns_packet response(void) {
    return (dns_packet){.id = 0x1234, .qr = 1, .rd = 1, .ra = 1, .qd_count = 1,
                        .question = {.name = "example.com", .type = DNS_TYPE_A, .class = DNS_CLASS_IN}};
}

// ERRORS
static void test_make_error(void) {
    dns_record answer = record("example.com", DNS_TYPE_A, IP, 4);
    dns_packet query = {.id = 0xBEEF, .rd = 1, .aa = 1, .qd_count = 1, .an_count = 1, .answers = &answer,
                        .question = {.name = "example.com", .type = DNS_TYPE_A, .class = DNS_CLASS_IN}};
    uint8_t out[512];
    const int len = make_error(&query, DNS_RCODE_SERVFAIL, out, sizeof out);
    CHECK(len > 0);

    dns_packet p;
    CHECK(parse_dns_packet(out, len, &p) == len);
    CHECK(p.id == 0xBEEF);
    CHECK(p.qr == 1 && p.ra == 1 && p.rd == 1 && p.aa == 0);
    CHECK(p.rcode == DNS_RCODE_SERVFAIL);
    CHECK(p.an_count == 0 && p.ns_count == 0 && p.ar_count == 0);
    CHECK(strcmp(p.question.name, "example.com") == 0);
    free_dns_packet(&p);
}

// EDNS
static void test_client_limit(void) {
    dns_packet p = {0};
    CHECK(client_limit(&p) == 512); // No OPT record

    dns_record opt = {.type = DNS_TYPE_OPT};
    p.ar_count = 1;
    p.additional = &opt;
    opt.class = 1232;
    CHECK(client_limit(&p) == 1232);
    opt.class = 100;
    CHECK(client_limit(&p) == 512); // RFC 6891: values below 512 are treated as 512
    opt.class = 65000;
    CHECK(client_limit(&p) == BUF_SIZE);
}

static void test_strip_opt(void) {
    dns_record additional[3] = {
        record("ns1.example.com", DNS_TYPE_A, IP, 4),
        {.type = DNS_TYPE_OPT, .class = 1232, .rdata = malloc(1)}, // strip_opt frees it
        record("ns2.example.com", DNS_TYPE_A, IP, 4),
    };
    dns_packet p = {.ar_count = 3, .additional = additional};
    strip_opt(&p);
    CHECK(p.ar_count == 2);
    CHECK(strcmp(p.additional[0].name, "ns1.example.com") == 0);
    CHECK(strcmp(p.additional[1].name, "ns2.example.com") == 0);
}

// TRUNCATION
static void test_write_reply_fits(void) {
    dns_record answer = record("example.com", DNS_TYPE_A, IP, 4);
    dns_packet reply = response();
    reply.an_count = 1;
    reply.answers = &answer;

    uint8_t out[512];
    const int len = write_reply(out, sizeof out, reply);
    dns_packet p;
    CHECK(len > 0 && parse_dns_packet(out, len, &p) == len);
    CHECK(p.an_count == 1 && p.tc == 0);
    free_dns_packet(&p);
}

// Additional records are dropped first, as the client can do without them
static void test_write_reply_drops_additional(void) {
    dns_record answer = record("example.com", DNS_TYPE_A, IP, 4);
    dns_record extra = record("example.com", DNS_TYPE_TXT, BIG_RDATA, sizeof BIG_RDATA);
    dns_packet reply = response();
    reply.an_count = 1;
    reply.answers = &answer;
    reply.ar_count = 1;
    reply.additional = &extra;

    uint8_t out[300];
    const int len = write_reply(out, sizeof out, reply);
    dns_packet p;
    CHECK(len > 0 && parse_dns_packet(out, len, &p) == len);
    CHECK(p.an_count == 1 && p.ar_count == 0 && p.tc == 0);
    free_dns_packet(&p);
}

// Then authority, as long as there's an answer
static void test_write_reply_drops_authority(void) {
    dns_record answer = record("example.com", DNS_TYPE_A, IP, 4);
    dns_record auth = record("example.com", DNS_TYPE_TXT, BIG_RDATA, sizeof BIG_RDATA);
    dns_packet reply = response();
    reply.an_count = 1;
    reply.answers = &answer;
    reply.ns_count = 1;
    reply.authority = &auth;

    uint8_t out[300];
    const int len = write_reply(out, sizeof out, reply);
    dns_packet p;
    CHECK(len > 0 && parse_dns_packet(out, len, &p) == len);
    CHECK(p.an_count == 1 && p.ns_count == 0 && p.tc == 0);
    free_dns_packet(&p);
}

// A negative answer keeps its SOA, so when that alone doesn't fit, it's truncated instead
static void test_write_reply_keeps_authority_without_answer(void) {
    dns_record auth = record("example.com", DNS_TYPE_SOA, BIG_RDATA, sizeof BIG_RDATA);
    dns_packet reply = response();
    reply.rcode = DNS_RCODE_NXDOMAIN;
    reply.ns_count = 1;
    reply.authority = &auth;

    uint8_t out[300];
    const int len = write_reply(out, sizeof out, reply);
    dns_packet p;
    CHECK(len > 0 && parse_dns_packet(out, len, &p) == len);
    CHECK(p.tc == 1 && p.ns_count == 0);
    free_dns_packet(&p);
}

// If the answer itself doesn't fit, the client gets an empty reply with TC set, telling it to retry over TCP
static void test_write_reply_truncates(void) {
    dns_record answer = record("example.com", DNS_TYPE_TXT, BIG_RDATA, sizeof BIG_RDATA);
    dns_packet reply = response();
    reply.an_count = 1;
    reply.answers = &answer;

    uint8_t out[300];
    const int len = write_reply(out, sizeof out, reply);
    dns_packet p;
    CHECK(len > 0 && parse_dns_packet(out, len, &p) == len);
    CHECK(p.tc == 1);
    CHECK(p.an_count == 0 && p.ns_count == 0 && p.ar_count == 0);
    CHECK(p.id == 0x1234 && strcmp(p.question.name, "example.com") == 0);
    free_dns_packet(&p);
}

// ADDRESSES
static void test_from_server(void) {
    struct sockaddr_in from;
    make_addr("192.0.2.1", 53, &from);
    CHECK(from_server(&from, "192.0.2.1"));
    CHECK(!from_server(&from, "192.0.2.2"));
    CHECK(!from_server(&from, "not an ip"));

    make_addr("192.0.2.1", 5353, &from);
    CHECK(!from_server(&from, "192.0.2.1")); // Replies must come from port 53
}

static void test_make_addr(void) {
    struct sockaddr_in a;
    CHECK(make_addr("127.0.0.1", 8053, &a));
    CHECK(a.sin_family == AF_INET);
    CHECK(ntohs(a.sin_port) == 8053);
    CHECK(ntohl(a.sin_addr.s_addr) == 0x7F000001);
    CHECK(!make_addr("256.0.0.1", 53, &a));
    CHECK(!make_addr("::1", 53, &a));
}

// BLOCKING
// Returns a blocklist holding just ads.example.com, or NULL on failure
static blocklist *ads_blocklist(void) {
    char dir[PATH_MAX];
    const char *base = getenv("TMPDIR");
    if (!FORMAT(dir, "%s/dns_network_XXXXXX", base && *base ? base : "/tmp")) return NULL;
    if (!mkdtemp(dir)) { perror("mkdtemp"); return NULL; }
    char path[PATH_MAX];
    if (!FORMAT(path, "%s/list.txt", dir)) { rmdir(dir); return NULL; }
    FILE *f = fopen(path, "w");
    if (f) { fputs("ads.example.com\n", f); fclose(f); }

    blocklist *l = blocklist_create(8);
    if (l) blocklist_load(path, l);
    unlink(path);
    rmdir(dir);
    return l;
}

// A CNAME pointing to a blocked domain blocks the reply, so blocklists can't be dodged with an alias
static void test_reply_is_blocked(void) {
    blocklist *l = ads_blocklist();
    REQUIRE(l);

    dns_packet p = response();
    dns_record to_blocked = record("www.example.com", DNS_TYPE_CNAME, (uint8_t *)ADS_EXAMPLE_COM, sizeof ADS_EXAMPLE_COM);
    p.an_count = 1;
    p.answers = &to_blocked;
    CHECK(reply_is_blocked(&p, l));

    dns_record to_allowed = record("www.example.com", DNS_TYPE_CNAME, (uint8_t *)CDN_EXAMPLE_NET, sizeof CDN_EXAMPLE_NET);
    p.answers = &to_allowed;
    CHECK(!reply_is_blocked(&p, l));

    // Only CNAME targets are checked; the record names were already checked against the question
    dns_record a = record("ads.example.com", DNS_TYPE_A, IP, 4);
    p.answers = &a;
    CHECK(!reply_is_blocked(&p, l));

    blocklist_free(l);
}

// Caches one CNAME or A record under name
static void cache_record_for(cache *c, const char *name, const uint16_t type, const uint8_t *rdata, const uint16_t rdlength) {
    dns_record answer = record(name, type, (uint8_t *)rdata, rdlength);
    dns_packet p = {.qr = 1, .aa = 1, .qd_count = 1, .an_count = 1, .answers = &answer, .question = {.type = type, .class = DNS_CLASS_IN}};
    strncpy(p.question.name, name, sizeof p.question.name - 1);
    cache_insert(c, &p, "", false);
}

// Returns a socket on a free localhost port, with its address in *addr, or -1 on failure
static int local_socket(struct sockaddr_in *addr) {
    const int sock = open_listener(0, "127.0.0.1");
    socklen_t len = sizeof *addr;
    if (sock >= 0 && getsockname(sock, (struct sockaddr *)addr, &len) < 0) { close(sock); return -1; }
    return sock;
}

// Waits up to a second for a packet, so a test that goes wrong fails instead of hanging
static bool wait_readable(const int sock) {
    struct pollfd fd = {.fd = sock, .events = POLLIN};
    return poll(&fd, 1, 1000) == 1;
}

// Receives and parses a reply into *p, which has to be freed if this returns true
static bool receive_reply(const int sock, dns_packet *p) {
    uint8_t buf[BUF_SIZE];
    if (!wait_readable(sock)) return false;
    const ssize_t n = recv(sock, buf, sizeof buf, 0);
    *p = (dns_packet){0};
    if (n >= 0 && parse_dns_packet(buf, n, p) >= 0) return true;
    free_dns_packet(p);
    return false;
}

// Asks handle_client for www.example.com A, with c as the cache. Returns whether it replied, with the reply in *out
static bool ask_client_handler(cache *c, blocklist *bl, dns_packet *out) {
    config cfg;
    if (!config_init(&cfg)) return false;
    local_records *locals = local_records_create(1);
    popular_counts qc = popular_counts_create(8);
    struct sockaddr_in server_addr, client_addr;
    const int server = local_socket(&server_addr);
    const int client = local_socket(&client_addr);
    const int upstream = open_upstream();

    const dns_packet query = {.id = 0x1234, .qd_count = 1, // No RD, so nothing is ever sent upstream
                              .question = {.name = "www.example.com", .type = DNS_TYPE_A, .class = DNS_CLASS_IN}};
    uint8_t buf[512];
    const int len = create_dns_packet(buf, sizeof buf, &query);
    bool replied = false;
    if (locals && server >= 0 && client >= 0 && upstream >= 0 && len > 0 &&
        sendto(client, buf, len, 0, (struct sockaddr *)&server_addr, sizeof server_addr) == len && wait_readable(server)) {
        handle_client(server, upstream, c, &qc, bl, locals, &cfg);
        replied = receive_reply(client, out);
    }

    if (server >= 0) close(server);
    if (client >= 0) close(client);
    if (upstream >= 0) close(upstream);
    popular_counts_free(&qc);
    if (locals) local_records_free(locals);
    config_free(&cfg);
    return replied;
}

// Entries loaded from the database may have been cached before their target was added to the blocklist
static void test_cached_cname_to_blocked(void) {
    blocklist *l = ads_blocklist();
    REQUIRE(l);
    cache c = cache_create(8);
    cache_record_for(&c, "www.example.com", DNS_TYPE_CNAME, ADS_EXAMPLE_COM, sizeof ADS_EXAMPLE_COM);
    cache_record_for(&c, "ads.example.com", DNS_TYPE_A, IP, 4);

    dns_packet p;
    const bool replied = ask_client_handler(&c, l, &p);
    CHECK(replied);
    if (replied) {
        CHECK(p.id == 0x1234);
        CHECK(p.rcode == DNS_RCODE_NXDOMAIN);
        CHECK(p.an_count == 0);
        free_dns_packet(&p);
    }
    cache_free(&c);
    blocklist_free(l);
}

static void test_cached_cname_to_allowed(void) {
    blocklist *l = ads_blocklist();
    REQUIRE(l);
    cache c = cache_create(8);
    cache_record_for(&c, "www.example.com", DNS_TYPE_CNAME, CDN_EXAMPLE_NET, sizeof CDN_EXAMPLE_NET);
    cache_record_for(&c, "cdn.example.net", DNS_TYPE_A, IP, 4);

    dns_packet p;
    const bool replied = ask_client_handler(&c, l, &p);
    CHECK(replied);
    if (replied) {
        CHECK(p.rcode == DNS_RCODE_NOERROR);
        CHECK(p.an_count == 2);
        free_dns_packet(&p);
    }
    cache_free(&c);
    blocklist_free(l);
}

// Plays the nameserver for a client's lookup of www.example.com A, replying with just a CNAME to cdn.example.net, so the
// rest of the answer comes from c. Returns whether the client got a reply, with it in *out
static bool ask_upstream_handler(cache *c, blocklist *bl, dns_packet *out) {
    struct sockaddr_in upstream_addr, nameserver_addr, client_addr, server_addr;
    const int upstream = local_socket(&upstream_addr);
    const int nameserver = local_socket(&nameserver_addr);
    const int client = local_socket(&client_addr);
    const int server = local_socket(&server_addr);

    const dns_question question = {.name = "www.example.com", .type = DNS_TYPE_A, .class = DNS_CLASS_IN};
    const pending_query q = {.client = client_addr, .client_id = 0x1234, .client_len = sizeof client_addr, .client_limit = 512,
                             .question = question, .original = question, .start_time = now_nanos()};
    const int id = pending_add(&q);
    bool replied = false;
    if (upstream >= 0 && nameserver >= 0 && client >= 0 && server >= 0 && id >= 0) {
        pending_query *pq = pending_find(id);
        strcpy(pq->servers[0], "127.0.0.1");
        pq->server_count = 1;
        pq->current = 0;

        dns_record cname = record("www.example.com", DNS_TYPE_CNAME, (uint8_t *)CDN_EXAMPLE_NET, sizeof CDN_EXAMPLE_NET);
        const dns_packet reply = {.id = id, .qr = 1, .aa = 1, .qd_count = 1, .an_count = 1, .answers = &cname, .question = question};
        uint8_t buf[512];
        const int len = create_dns_packet(buf, sizeof buf, &reply);
        fake_server_port = nameserver_addr.sin_port;
        if (len > 0 && sendto(nameserver, buf, len, 0, (struct sockaddr *)&upstream_addr, sizeof upstream_addr) == len &&
            wait_readable(upstream)) {
            bool rescan = false;
            handle_upstream(upstream, server, c, bl, &rescan);
            replied = receive_reply(client, out);
        }
        fake_server_port = 0;

        pq = pending_find_question(&question); // Only still there if something went wrong
        if (pq) pending_remove(pq);
    }

    if (upstream >= 0) close(upstream);
    if (nameserver >= 0) close(nameserver);
    if (client >= 0) close(client);
    if (server >= 0) close(server);
    return replied;
}

// The nameserver's own reply looks fine, and the blocked name is only in the part of the chain that was cached
static void test_new_cname_to_cached_blocked(void) {
    blocklist *l = ads_blocklist();
    REQUIRE(l);
    cache c = cache_create(8);
    cache_record_for(&c, "cdn.example.net", DNS_TYPE_CNAME, ADS_EXAMPLE_COM, sizeof ADS_EXAMPLE_COM);
    cache_record_for(&c, "ads.example.com", DNS_TYPE_A, IP, 4);

    dns_packet p;
    const bool replied = ask_upstream_handler(&c, l, &p);
    CHECK(replied);
    if (replied) {
        CHECK(p.id == 0x1234);
        CHECK(p.rcode == DNS_RCODE_NXDOMAIN);
        CHECK(p.an_count == 0);
        CHECK(strcmp(p.question.name, "www.example.com") == 0);
        free_dns_packet(&p);
    }
    cache_free(&c);
    blocklist_free(l);
}

static void test_new_cname_to_cached_allowed(void) {
    blocklist *l = ads_blocklist();
    REQUIRE(l);
    cache c = cache_create(8);
    cache_record_for(&c, "cdn.example.net", DNS_TYPE_A, IP, 4);

    dns_packet p;
    const bool replied = ask_upstream_handler(&c, l, &p);
    CHECK(replied);
    if (replied) {
        CHECK(p.rcode == DNS_RCODE_NOERROR);
        CHECK(p.an_count == 2);
        free_dns_packet(&p);
    }
    cache_free(&c);
    blocklist_free(l);
}

// POPULAR REFETCHING
static const uint8_t NS1_EXAMPLE_COM[] = {3, 'n', 's', '1', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0};
static uint8_t LOCALHOST[] = {127, 0, 0, 1};

// Caches ns1.example.com at 127.0.0.1 as example.com's nameserver, so refetches go to localhost, not the real roots
static void cache_local_nameserver(cache *c) {
    dns_record ns = record("example.com", DNS_TYPE_NS, (uint8_t *)NS1_EXAMPLE_COM, sizeof NS1_EXAMPLE_COM);
    ns.ttl = 3600;
    dns_packet p = {.qr = 1, .aa = 1, .qd_count = 1, .an_count = 1, .answers = &ns,
                    .question = {.name = "example.com", .type = DNS_TYPE_NS, .class = DNS_CLASS_IN}};
    cache_insert(c, &p, "", false);

    dns_record a = record("ns1.example.com", DNS_TYPE_A, LOCALHOST, 4);
    a.ttl = 3600;
    p.answers = &a;
    p.question = (dns_question){.name = "ns1.example.com", .type = DNS_TYPE_A, .class = DNS_CLASS_IN};
    cache_insert(c, &p, "", false);
}

// Caches an A answer for www.example.com with the given TTL
static void cache_www(cache *c, const uint32_t ttl) {
    dns_record a = record("www.example.com", DNS_TYPE_A, IP, 4);
    a.ttl = ttl;
    const dns_packet p = {.qr = 1, .aa = 1, .qd_count = 1, .an_count = 1, .answers = &a,
                          .question = {.name = "www.example.com", .type = DNS_TYPE_A, .class = DNS_CLASS_IN}};
    cache_insert(c, &p, "", false);
}

// Stands in for a background refresh finishing, so the next rescan doesn't skip the name for being pending
static void finish_refetch(const dns_question *q) {
    pending_query *pq = pending_find_question(q);
    if (pq) pending_remove(pq);
}

// A popular name about to expire gets one background refresh, which records the expiry it was sent for
static void test_refetch_sends_expiring(void) {
    cache c = cache_create(8);
    cache_local_nameserver(&c);
    cache_www(&c, REFETCH_THRESHOLD_SECS - 2);
    popular_question_entry e = {.question = {.name = "www.example.com", .type = DNS_TYPE_A, .class = DNS_CLASS_IN}, .count = 1};
    popular_heap h = popular_heap_create(4);
    popular_heap_offer(&h, &e);
    const int sock = open_upstream();
    REQUIRE(sock >= 0);

    popular_refetch_expiring(&h, &c, sock);
    const pending_query *pq = pending_find_question(&e.question);
    CHECK(pq && pq->background_refresh);
    CHECK(e.refetched_expiry == cache_lookup_expiry(&c, &e.question));

    finish_refetch(&e.question);
    close(sock);
    free(h.questions);
    cache_free(&c);
}

// The storm: rescans kept re-sending names whose refresh hadn't moved their expiry on. Now each expiry gets one refresh
static void test_refetch_once_per_expiry(void) {
    cache c = cache_create(8);
    cache_local_nameserver(&c);
    cache_www(&c, REFETCH_THRESHOLD_SECS - 2);
    popular_question_entry e = {.question = {.name = "www.example.com", .type = DNS_TYPE_A, .class = DNS_CLASS_IN}, .count = 1};
    popular_heap h = popular_heap_create(4);
    popular_heap_offer(&h, &e);
    const int sock = open_upstream();
    REQUIRE(sock >= 0);

    popular_refetch_expiring(&h, &c, sock);
    finish_refetch(&e.question); // Finished without changing the expiry, like a failed refresh

    for (int i = 0; i < 10; i++) popular_refetch_expiring(&h, &c, sock);
    CHECK(!pending_find_question(&e.question));

    finish_refetch(&e.question);
    close(sock);
    free(h.questions);
    cache_free(&c);
}

// A refresh that succeeds gives a new expiry, which gets its own refresh when it's close
static void test_refetch_again_after_new_expiry(void) {
    cache c = cache_create(8);
    cache_local_nameserver(&c);
    cache_www(&c, REFETCH_THRESHOLD_SECS - 2);
    popular_question_entry e = {.question = {.name = "www.example.com", .type = DNS_TYPE_A, .class = DNS_CLASS_IN}, .count = 1};
    popular_heap h = popular_heap_create(4);
    popular_heap_offer(&h, &e);
    const int sock = open_upstream();
    REQUIRE(sock >= 0);

    popular_refetch_expiring(&h, &c, sock);
    const time_t first = e.refetched_expiry;
    finish_refetch(&e.question);

    cache_www(&c, REFETCH_THRESHOLD_SECS - 1); // The refresh's answer: a later expiry, still close enough to refetch
    popular_refetch_expiring(&h, &c, sock);
    CHECK(pending_find_question(&e.question));
    CHECK(e.refetched_expiry != first);
    CHECK(e.refetched_expiry == cache_lookup_expiry(&c, &e.question));

    finish_refetch(&e.question);
    close(sock);
    free(h.questions);
    cache_free(&c);
}

// A name far from expiring isn't refetched, and its refresh is scheduled for when it gets close
static void test_refetch_skips_fresh(void) {
    cache c = cache_create(8);
    cache_local_nameserver(&c);
    cache_www(&c, 300);
    popular_question_entry e = {.question = {.name = "www.example.com", .type = DNS_TYPE_A, .class = DNS_CLASS_IN}, .count = 1};
    popular_heap h = popular_heap_create(4);
    popular_heap_offer(&h, &e);
    const int sock = open_upstream();
    REQUIRE(sock >= 0);

    const time_t next = popular_refetch_expiring(&h, &c, sock);
    CHECK(!pending_find_question(&e.question));
    CHECK(next == cache_lookup_expiry(&c, &e.question) - REFETCH_THRESHOLD_SECS);

    close(sock);
    free(h.questions);
    cache_free(&c);
}

// A name with nothing cached (its expiry is 0) isn't refetched, so a name that keeps failing can't loop
static void test_refetch_skips_uncached(void) {
    cache c = cache_create(8);
    cache_local_nameserver(&c);
    popular_question_entry e = {.question = {.name = "www.example.com", .type = DNS_TYPE_A, .class = DNS_CLASS_IN}, .count = 1};
    popular_heap h = popular_heap_create(4);
    popular_heap_offer(&h, &e);
    const int sock = open_upstream();
    REQUIRE(sock >= 0);

    for (int i = 0; i < 10; i++) popular_refetch_expiring(&h, &c, sock);
    CHECK(!pending_find_question(&e.question));

    finish_refetch(&e.question);
    close(sock);
    free(h.questions);
    cache_free(&c);
}

int main(void) {
    RUN(test_make_error);
    RUN(test_client_limit);
    RUN(test_strip_opt);
    RUN(test_write_reply_fits);
    RUN(test_write_reply_drops_additional);
    RUN(test_write_reply_drops_authority);
    RUN(test_write_reply_keeps_authority_without_answer);
    RUN(test_write_reply_truncates);
    RUN(test_from_server);
    RUN(test_make_addr);
    RUN(test_reply_is_blocked);
    RUN(test_cached_cname_to_blocked);
    RUN(test_cached_cname_to_allowed);
    RUN(test_new_cname_to_cached_blocked);
    RUN(test_new_cname_to_cached_allowed);

    RUN(test_refetch_sends_expiring);
    RUN(test_refetch_once_per_expiry);
    RUN(test_refetch_again_after_new_expiry);
    RUN(test_refetch_skips_fresh);
    RUN(test_refetch_skips_uncached);

    printf("\n%d/%d checks passed\n", checks - failures, checks);
    return failures ? 1 : 0;
}
