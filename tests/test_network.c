// network.c's only public function runs the server loop, so its helpers are static.
// Including the source gives this test access to them; dnscore's copy of network.o is never linked in,
// as nothing here needs a symbol from it
#include "../src/network.c"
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

// LOGGING
static void test_dns_type_name(void) {
    CHECK(strcmp(dns_type_name(DNS_TYPE_A), "A") == 0);
    CHECK(strcmp(dns_type_name(DNS_TYPE_AAAA), "AAAA") == 0);
    CHECK(strcmp(dns_type_name(DNS_TYPE_HTTPS), "HTTPS") == 0);
    CHECK(strcmp(dns_type_name(99), "TYPE99") == 0);
}

static void test_format_duration(void) {
    char buf[16];
    format_duration(999, buf, sizeof buf);
    CHECK(strcmp(buf, "999 ns") == 0);
    format_duration(1000, buf, sizeof buf);
    CHECK(strcmp(buf, "1 us") == 0);
    format_duration(28500, buf, sizeof buf);
    CHECK(strcmp(buf, "28 us") == 0);
    format_duration(142000000, buf, sizeof buf);
    CHECK(strcmp(buf, "142 ms") == 0);
    format_duration(2000000000, buf, sizeof buf);
    CHECK(strcmp(buf, "2 s") == 0);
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
// A CNAME pointing to a blocked domain blocks the reply, so blocklists can't be dodged with an alias
static void test_reply_is_blocked(void) {
    char dir[PATH_MAX];
    const char *base = getenv("TMPDIR");
    snprintf(dir, sizeof dir, "%s/dns_network_XXXXXX", base && *base ? base : "/tmp");
    if (!mkdtemp(dir)) { perror("mkdtemp"); CHECK(false); return; }
    char path[PATH_MAX];
    if (!FORMAT(path, "%s/list.txt", dir)) { rmdir(dir); CHECK(!"path too long"); return; }
    FILE *f = fopen(path, "w");
    if (f) { fputs("ads.example.com\n", f); fclose(f); }

    list *l = list_create(8);
    load_blocklist(path, l);
    unlink(path);
    rmdir(dir);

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

    list_free(l);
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
    query *pq = pending_find_question(q);
    if (pq) pending_remove(pq);
}

// A popular name about to expire gets one background refresh, which records the expiry it was sent for
static void test_refetch_sends_expiring(void) {
    cache c = cache_create(8);
    cache_local_nameserver(&c);
    cache_www(&c, REFETCH_THRESHOLD_SECS - 2);
    question_entry e = {.question = {.name = "www.example.com", .type = DNS_TYPE_A, .class = DNS_CLASS_IN}, .count = 1};
    heap h = heap_create(4);
    heap_offer(&h, &e);
    const int sock = open_upstream();
    REQUIRE(sock >= 0);

    popular_refetch_expiring(&h, &c, sock);
    const query *pq = pending_find_question(&e.question);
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
    question_entry e = {.question = {.name = "www.example.com", .type = DNS_TYPE_A, .class = DNS_CLASS_IN}, .count = 1};
    heap h = heap_create(4);
    heap_offer(&h, &e);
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
    question_entry e = {.question = {.name = "www.example.com", .type = DNS_TYPE_A, .class = DNS_CLASS_IN}, .count = 1};
    heap h = heap_create(4);
    heap_offer(&h, &e);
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
    question_entry e = {.question = {.name = "www.example.com", .type = DNS_TYPE_A, .class = DNS_CLASS_IN}, .count = 1};
    heap h = heap_create(4);
    heap_offer(&h, &e);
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
    question_entry e = {.question = {.name = "www.example.com", .type = DNS_TYPE_A, .class = DNS_CLASS_IN}, .count = 1};
    heap h = heap_create(4);
    heap_offer(&h, &e);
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
    RUN(test_dns_type_name);
    RUN(test_format_duration);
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

    RUN(test_refetch_sends_expiring);
    RUN(test_refetch_once_per_expiry);
    RUN(test_refetch_again_after_new_expiry);
    RUN(test_refetch_skips_fresh);
    RUN(test_refetch_skips_uncached);

    printf("\n%d/%d checks passed\n", checks - failures, checks);
    return failures ? 1 : 0;
}
