#include "resolver.h"
#include "harness.h"

#include <string.h>
#include <strings.h>

// The resolver never touches the network: it writes the next query into a buffer and says where to send it,
// so each test plays the part of the nameservers by feeding it replies

// FIXTURES
// Names in rdata are in wire format
static const uint8_t NS1_EXAMPLE_COM[] = {3, 'n', 's', '1', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0};
static const uint8_t CDN_EXAMPLE_NET[] = {3, 'c', 'd', 'n', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'n', 'e', 't', 0};
static const uint8_t NS2_EXAMPLE_COM[] = {3, 'n', 's', '2', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0};
static const uint8_t IP_GLUE[] = {192, 0, 2, 1};
static const uint8_t IP_GLUE_2[] = {192, 0, 2, 2};
// mname "." + rname "." + serial, refresh, retry, expire, minimum
static const uint8_t SOA[] = {0, 0, 0, 0, 0, 1, 0, 0, 0x0E, 0x10, 0, 0, 0x02, 0x58, 0, 0x09, 0x3A, 0x80, 0, 0, 0, 60};
static const uint8_t IP_ANSWER[] = {93, 184, 215, 14};

static dns_record record(const char *name, const uint16_t type, const uint8_t *rdata, const uint16_t rdlength) {
    dns_record r = {.type = type, .class = DNS_CLASS_IN, .ttl = 300, .rdlength = rdlength, .rdata = (uint8_t *)rdata};
    strncpy(r.name, name, sizeof r.name - 1);
    return r;
}

// Caches a reply holding the given records in its answer and authority sections, as if from a root server
static void cache_records(cache *c, const char *qname, const uint16_t qtype, const uint8_t rcode,
                          dns_record *answers, const uint16_t an_count, dns_record *authority, const uint16_t ns_count) {
    dns_packet p = {.qr = 1, .aa = 1, .rcode = rcode, .qd_count = 1, .an_count = an_count, .answers = answers,
                    .ns_count = ns_count, .authority = authority, .question = {.type = qtype, .class = DNS_CLASS_IN}};
    strncpy(p.question.name, qname, sizeof p.question.name - 1);
    cache_insert(c, &p, "", false);
}

// Returns a reply whose only answer is the CNAME www.example.com -> cdn.example.net
// On the heap, as follow_cname frees it when it answers from the cache
static dns_packet heap_cname_reply(void) {
    dns_packet p = {.qr = 1, .aa = 1, .an_count = 1};
    p.answers = calloc(1, sizeof *p.answers);
    p.answers[0] = record("www.example.com", DNS_TYPE_CNAME, NULL, sizeof CDN_EXAMPLE_NET);
    p.answers[0].rdata = malloc(sizeof CDN_EXAMPLE_NET);
    memcpy(p.answers[0].rdata, CDN_EXAMPLE_NET, sizeof CDN_EXAMPLE_NET);
    return p;
}

// Adds a client lookup for name to the pending table and returns it
static pending_query *new_lookup(const char *name, const uint16_t type) {
    pending_query in = {.question = {.type = type, .class = DNS_CLASS_IN}};
    strncpy(in.question.name, name, sizeof in.question.name - 1);
    return pending_find((uint16_t)pending_add(&in));
}

// Returns true if next_ip is one of the root servers' addresses
static bool is_root(const char *ip) {
    const char *roots[] = {"198.41.0.4", "170.247.170.2", "192.33.4.12", "199.7.91.13", "192.203.230.10",
                           "192.5.5.241", "192.112.36.4", "198.97.190.53", "192.36.148.17", "192.58.128.30",
                           "193.0.14.129", "199.7.83.42", "202.12.27.33"};
    for (size_t i = 0; i < sizeof roots / sizeof roots[0]; i++) {
        if (strcmp(ip, roots[i]) == 0) return true;
    }
    return false;
}

// STARTING
static void test_start_queries_a_root(void) {
    cache c = cache_create(8);
    pending_query *q = new_lookup("example.com", DNS_TYPE_A);
    uint8_t out[512];
    int len;
    char ip[INET_ADDRSTRLEN];

    CHECK(resolver_start(&c, q, out, sizeof out, &len, ip) == RESOLVE_SEND);
    CHECK(is_root(ip));
    CHECK(q->server_count == MAX_SERVERS);
    CHECK(strcmp(q->original.name, "example.com") == 0);

    // The query written out should ask the same question, with EDNS advertising our UDP size
    dns_packet sent;
    CHECK(parse_dns_packet(out, len, &sent) == len);
    CHECK(sent.id == q->id);
    CHECK(sent.qr == 0);
    CHECK(sent.rd == 0); // Iterative, so recursion isn't requested
    CHECK(strcasecmp(sent.question.name, "example.com") == 0); // Sent in a random case
    CHECK(strcmp(sent.question.name, q->question.name) == 0); // Replies are compared with this, so it has to match exactly
    CHECK(sent.question.type == DNS_TYPE_A);
    CHECK(sent.ar_count == 1);
    if (sent.ar_count == 1) {
        CHECK(sent.additional[0].type == DNS_TYPE_OPT);
        CHECK(sent.additional[0].class == EDNS_UDP_SIZE);
    }
    free_dns_packet(&sent);
    pending_remove(q);
    cache_free(&c);
}

// RESPONSES
static void test_answer_finishes(void) {
    cache c = cache_create(8);
    pending_query *q = new_lookup("example.com", DNS_TYPE_A);
    uint8_t out[512];
    int len;
    char ip[INET_ADDRSTRLEN];
    resolver_start(&c, q, out, sizeof out, &len, ip);

    dns_record answer = record("example.com", DNS_TYPE_A, IP_ANSWER, 4);
    dns_packet reply = {.qr = 1, .aa = 1, .an_count = 1, .answers = &answer, .question = q->question};
    pending_query *qp = q;
    CHECK(resolver_on_response(&c, &qp, &reply, out, sizeof out, &len, ip) == RESOLVE_DONE);
    CHECK(qp == q);
    pending_remove(q);
    cache_free(&c);
}

static void test_nxdomain_finishes(void) {
    cache c = cache_create(8);
    pending_query *q = new_lookup("missing.example.com", DNS_TYPE_A);
    uint8_t out[512];
    int len;
    char ip[INET_ADDRSTRLEN];
    resolver_start(&c, q, out, sizeof out, &len, ip);

    dns_packet reply = {.qr = 1, .rcode = DNS_RCODE_NXDOMAIN, .question = q->question};
    pending_query *qp = q;
    CHECK(resolver_on_response(&c, &qp, &reply, out, sizeof out, &len, ip) == RESOLVE_DONE);
    pending_remove(q);
    cache_free(&c);
}

// SERVFAIL, REFUSED etc. and truncated replies are retried on the next server
static void test_error_and_truncation_try_next_server(void) {
    cache c = cache_create(8);
    pending_query *q = new_lookup("example.com", DNS_TYPE_A);
    uint8_t out[512];
    int len;
    char ip[INET_ADDRSTRLEN];
    resolver_start(&c, q, out, sizeof out, &len, ip);

    dns_packet servfail = {.qr = 1, .rcode = DNS_RCODE_SERVFAIL};
    pending_query *qp = q;
    CHECK(resolver_on_response(&c, &qp, &servfail, out, sizeof out, &len, ip) == RESOLVE_SEND);
    CHECK(q->current == 1);
    CHECK(strcmp(ip, q->servers[1]) == 0);

    dns_packet truncated = {.qr = 1, .tc = 1};
    CHECK(resolver_on_response(&c, &qp, &truncated, out, sizeof out, &len, ip) == RESOLVE_SEND);
    CHECK(q->current == 2);
    pending_remove(q);
    cache_free(&c);
}

// A referral with glue sends the next query straight to the glue address
static void test_referral_with_glue(void) {
    cache c = cache_create(8);
    pending_query *q = new_lookup("www.example.com", DNS_TYPE_A);
    uint8_t out[512];
    int len;
    char ip[INET_ADDRSTRLEN];
    resolver_start(&c, q, out, sizeof out, &len, ip);

    dns_record ns = record("example.com", DNS_TYPE_NS, NS1_EXAMPLE_COM, sizeof NS1_EXAMPLE_COM);
    dns_record glue = record("ns1.example.com", DNS_TYPE_A, IP_GLUE, 4);
    dns_packet referral = {.qr = 1, .ns_count = 1, .authority = &ns, .ar_count = 1, .additional = &glue};
    pending_query *qp = q;
    CHECK(resolver_on_response(&c, &qp, &referral, out, sizeof out, &len, ip) == RESOLVE_SEND);
    CHECK(qp == q);
    CHECK(strcmp(ip, "192.0.2.1") == 0);
    CHECK(q->server_count == 1);
    CHECK(q->ns_count == 1 && strcmp(q->ns_names[0], "ns1.example.com") == 0);
    pending_remove(q);
    cache_free(&c);
}

// Glue for a nameserver the referral didn't name is ignored
static void test_referral_ignores_unrelated_glue(void) {
    cache c = cache_create(8);
    pending_query *q = new_lookup("www.example.com", DNS_TYPE_A);
    uint8_t out[512];
    int len;
    char ip[INET_ADDRSTRLEN];
    resolver_start(&c, q, out, sizeof out, &len, ip);

    dns_record ns = record("example.com", DNS_TYPE_NS, NS1_EXAMPLE_COM, sizeof NS1_EXAMPLE_COM);
    dns_record glue = record("ns9.other.org", DNS_TYPE_A, IP_GLUE, 4);
    dns_packet referral = {.qr = 1, .ns_count = 1, .authority = &ns, .ar_count = 1, .additional = &glue};
    pending_query *qp = q;
    resolver_on_response(&c, &qp, &referral, out, sizeof out, &len, ip);
    CHECK(strcmp(ip, "192.0.2.1") != 0);
    CHECK(qp != q); // Had to start a child lookup instead
    if (qp != q) pending_remove(qp);
    pending_remove(q);
    cache_free(&c);
}

// CHILD LOOKUPS
// Without glue, a child lookup finds the nameserver's address, then the parent carries on with it
static void test_referral_without_glue_uses_child(void) {
    cache c = cache_create(8);
    pending_query *q = new_lookup("www.example.com", DNS_TYPE_A);
    uint8_t out[512];
    int len;
    char ip[INET_ADDRSTRLEN];
    resolver_start(&c, q, out, sizeof out, &len, ip);

    dns_record ns = record("example.com", DNS_TYPE_NS, NS1_EXAMPLE_COM, sizeof NS1_EXAMPLE_COM);
    dns_packet referral = {.qr = 1, .ns_count = 1, .authority = &ns};
    pending_query *qp = q;
    CHECK(resolver_on_response(&c, &qp, &referral, out, sizeof out, &len, ip) == RESOLVE_SEND);

    pending_query *child = qp;
    CHECK(child != q);
    CHECK(child->parent == q);
    CHECK(q->waiting);
    CHECK(strcasecmp(child->question.name, "ns1.example.com") == 0);
    CHECK(child->question.type == DNS_TYPE_A);
    CHECK(is_root(ip));

    const uint16_t child_id = child->id;
    dns_record answer = record("ns1.example.com", DNS_TYPE_A, IP_GLUE, 4);
    dns_packet child_reply = {.qr = 1, .aa = 1, .an_count = 1, .answers = &answer};
    CHECK(resolver_on_response(&c, &qp, &child_reply, out, sizeof out, &len, ip) == RESOLVE_SEND);
    CHECK(qp == q);
    CHECK(!q->waiting);
    CHECK(strcmp(ip, "192.0.2.1") == 0);
    CHECK(pending_find(child_id) == NULL); // The child is done with
    pending_remove(q);
    cache_free(&c);
}

// The query budget is shared, so a child can't reset it
static void test_child_shares_query_budget(void) {
    cache c = cache_create(8);
    pending_query *q = new_lookup("www.example.com", DNS_TYPE_A);
    uint8_t out[512];
    int len;
    char ip[INET_ADDRSTRLEN];
    resolver_start(&c, q, out, sizeof out, &len, ip);
    q->queries_left = 5;

    dns_record ns = record("example.com", DNS_TYPE_NS, NS1_EXAMPLE_COM, sizeof NS1_EXAMPLE_COM);
    dns_packet referral = {.qr = 1, .ns_count = 1, .authority = &ns};
    pending_query *qp = q;
    resolver_on_response(&c, &qp, &referral, out, sizeof out, &len, ip);
    CHECK(qp->queries_left == 4);

    dns_record answer = record("ns1.example.com", DNS_TYPE_A, IP_GLUE, 4);
    dns_packet child_reply = {.qr = 1, .aa = 1, .an_count = 1, .answers = &answer};
    resolver_on_response(&c, &qp, &child_reply, out, sizeof out, &len, ip);
    CHECK(qp == q && q->queries_left == 3);
    pending_remove(q);
    cache_free(&c);
}

// A child that runs out of servers, with no other nameservers to try, fails the whole lookup
static void test_failed_child_fails_parent(void) {
    cache c = cache_create(8);
    pending_query *q = new_lookup("www.example.com", DNS_TYPE_A);
    uint8_t out[512];
    int len;
    char ip[INET_ADDRSTRLEN];
    resolver_start(&c, q, out, sizeof out, &len, ip);

    dns_record ns = record("example.com", DNS_TYPE_NS, NS1_EXAMPLE_COM, sizeof NS1_EXAMPLE_COM);
    dns_packet referral = {.qr = 1, .ns_count = 1, .authority = &ns};
    pending_query *qp = q;
    resolver_on_response(&c, &qp, &referral, out, sizeof out, &len, ip);
    const uint16_t child_id = qp->id;

    resolver_step step = RESOLVE_SEND;
    for (int i = 0; i < MAX_SERVERS && step == RESOLVE_SEND; i++) {
        step = resolver_on_timeout(&c, &qp, out, sizeof out, &len, ip);
    }
    CHECK(step == RESOLVE_FAILED);
    CHECK(qp == q); // Handed back to the parent, for network.c to fail
    CHECK(pending_find(child_id) == NULL);
    pending_remove(q);
    cache_free(&c);
}

// TIMEOUTS AND LIMITS
static void test_timeout_tries_next_server(void) {
    cache c = cache_create(8);
    pending_query *q = new_lookup("example.com", DNS_TYPE_A);
    uint8_t out[512];
    int len;
    char ip[INET_ADDRSTRLEN];
    resolver_start(&c, q, out, sizeof out, &len, ip);
    char first[INET_ADDRSTRLEN];
    memcpy(first, ip, sizeof first);

    pending_query *qp = q;
    CHECK(resolver_on_timeout(&c, &qp, out, sizeof out, &len, ip) == RESOLVE_SEND);
    CHECK(strcmp(ip, first) != 0);
    CHECK(is_root(ip));
    pending_remove(q);
    cache_free(&c);
}

static void test_all_servers_timing_out_fails(void) {
    cache c = cache_create(8);
    pending_query *q = new_lookup("example.com", DNS_TYPE_A);
    uint8_t out[512];
    int len;
    char ip[INET_ADDRSTRLEN];
    resolver_start(&c, q, out, sizeof out, &len, ip);

    pending_query *qp = q;
    int sends = 0;
    while (resolver_on_timeout(&c, &qp, out, sizeof out, &len, ip) == RESOLVE_SEND) sends++;
    CHECK(sends == MAX_SERVERS - 1); // Every root once, counting the first
    pending_remove(q);
    cache_free(&c);
}

static void test_out_of_queries_fails(void) {
    cache c = cache_create(8);
    pending_query *q = new_lookup("example.com", DNS_TYPE_A);
    uint8_t out[512];
    int len;
    char ip[INET_ADDRSTRLEN];
    resolver_start(&c, q, out, sizeof out, &len, ip);
    q->queries_left = 0;

    pending_query *qp = q;
    CHECK(resolver_on_timeout(&c, &qp, out, sizeof out, &len, ip) == RESOLVE_FAILED);
    pending_remove(q);
    cache_free(&c);
}

// CNAMES
// An answer that's only a CNAME restarts the lookup for its target
static void test_follows_cname(void) {
    cache c = cache_create(8);
    pending_query *q = new_lookup("www.example.com", DNS_TYPE_A);
    uint8_t out[512];
    int len;
    char ip[INET_ADDRSTRLEN];
    resolver_start(&c, q, out, sizeof out, &len, ip);

    dns_record cname = record("www.example.com", DNS_TYPE_CNAME, CDN_EXAMPLE_NET, sizeof CDN_EXAMPLE_NET);
    dns_packet reply = {.qr = 1, .aa = 1, .an_count = 1, .answers = &cname};
    pending_query *qp = q;
    CHECK(resolver_on_response(&c, &qp, &reply, out, sizeof out, &len, ip) == RESOLVE_SEND);
    CHECK(strcasecmp(q->question.name, "cdn.example.net") == 0);
    CHECK(strcmp(q->original.name, "www.example.com") == 0);
    CHECK(q->cname_count == 1);
    CHECK(is_root(ip)); // Starts again from the root

    dns_packet sent;
    CHECK(parse_dns_packet(out, len, &sent) == len);
    CHECK(strcasecmp(sent.question.name, "cdn.example.net") == 0);
    free_dns_packet(&sent);
    pending_remove(q);
    cache_free(&c);
}

// Asking for the CNAME itself, or for a type the answer already has, mustn't follow it
static void test_does_not_follow_cname_when_not_needed(void) {
    cache c = cache_create(8);
    uint8_t out[512];
    int len;
    char ip[INET_ADDRSTRLEN];

    pending_query *q = new_lookup("www.example.com", DNS_TYPE_CNAME);
    resolver_start(&c, q, out, sizeof out, &len, ip);
    dns_record cname = record("www.example.com", DNS_TYPE_CNAME, CDN_EXAMPLE_NET, sizeof CDN_EXAMPLE_NET);
    dns_packet reply = {.qr = 1, .aa = 1, .an_count = 1, .answers = &cname};
    pending_query *qp = q;
    CHECK(resolver_on_response(&c, &qp, &reply, out, sizeof out, &len, ip) == RESOLVE_DONE);
    pending_remove(q);

    q = new_lookup("www.example.com", DNS_TYPE_A);
    resolver_start(&c, q, out, sizeof out, &len, ip);
    dns_record both[] = {cname, record("cdn.example.net", DNS_TYPE_A, IP_ANSWER, 4)};
    dns_packet full = {.qr = 1, .aa = 1, .an_count = 2, .answers = both};
    qp = q;
    CHECK(resolver_on_response(&c, &qp, &full, out, sizeof out, &len, ip) == RESOLVE_DONE);
    CHECK(q->cname_count == 0);
    pending_remove(q);
    cache_free(&c);
}

// The client gets the CNAMEs followed, then the final answer, under the name it asked for
static void test_add_cnames_to_answer(void) {
    cache c = cache_create(8);
    pending_query *q = new_lookup("www.example.com", DNS_TYPE_A);
    uint8_t out[512];
    int len;
    char ip[INET_ADDRSTRLEN];
    resolver_start(&c, q, out, sizeof out, &len, ip);

    dns_record cname = record("www.example.com", DNS_TYPE_CNAME, CDN_EXAMPLE_NET, sizeof CDN_EXAMPLE_NET);
    dns_packet cname_reply = {.qr = 1, .aa = 1, .an_count = 1, .answers = &cname};
    pending_query *qp = q;
    resolver_on_response(&c, &qp, &cname_reply, out, sizeof out, &len, ip);

    // resolver_add_cnames replaces the answers array, so the final reply's has to be on the heap
    dns_packet final = {.qr = 1, .aa = 1, .an_count = 1, .question = q->question};
    final.answers = calloc(1, sizeof *final.answers);
    final.answers[0] = record("cdn.example.net", DNS_TYPE_A, NULL, 4);
    final.answers[0].rdata = malloc(4);
    memcpy(final.answers[0].rdata, IP_ANSWER, 4);

    resolver_add_cnames(q, &final);
    CHECK(strcmp(final.question.name, "www.example.com") == 0);
    CHECK(final.an_count == 2);
    if (final.an_count == 2) {
        CHECK(final.answers[0].type == DNS_TYPE_CNAME);
        CHECK(strcmp(final.answers[0].name, "www.example.com") == 0);
        CHECK(final.answers[0].rdlength == sizeof CDN_EXAMPLE_NET &&
              memcmp(final.answers[0].rdata, CDN_EXAMPLE_NET, sizeof CDN_EXAMPLE_NET) == 0);
        CHECK(final.answers[1].type == DNS_TYPE_A);
        CHECK(strcmp(final.answers[1].name, "cdn.example.net") == 0);
    }
    free_dns_packet(&final);
    pending_remove(q);
    cache_free(&c);
}

// With no CNAMEs followed, only the question is restored
static void test_add_cnames_without_cnames(void) {
    cache c = cache_create(8);
    pending_query *q = new_lookup("example.com", DNS_TYPE_A);
    uint8_t out[512];
    int len;
    char ip[INET_ADDRSTRLEN];
    resolver_start(&c, q, out, sizeof out, &len, ip);

    dns_record answer = record("example.com", DNS_TYPE_A, IP_ANSWER, 4);
    dns_packet reply = {.qr = 1, .an_count = 1, .answers = &answer, .question = {.name = "other"}};
    resolver_add_cnames(q, &reply);
    CHECK(reply.an_count == 1 && reply.answers == &answer);
    CHECK(strcmp(reply.question.name, "example.com") == 0);
    pending_remove(q);
    cache_free(&c);
}

// ZONES
static void test_start_without_cache_uses_root_zone(void) {
    cache c = cache_create(8);
    pending_query *q = new_lookup("www.example.com", DNS_TYPE_A);
    uint8_t out[512];
    int len;
    char ip[INET_ADDRSTRLEN];
    resolver_start(&c, q, out, sizeof out, &len, ip);
    CHECK(q->zone[0] == '\0');
    CHECK(q->ns_count == 0);
    pending_remove(q);
    cache_free(&c);
}

static void test_referral_sets_zone(void) {
    cache c = cache_create(8);
    pending_query *q = new_lookup("www.example.com", DNS_TYPE_A);
    uint8_t out[512];
    int len;
    char ip[INET_ADDRSTRLEN];
    resolver_start(&c, q, out, sizeof out, &len, ip);

    dns_record ns = record("example.com", DNS_TYPE_NS, NS1_EXAMPLE_COM, sizeof NS1_EXAMPLE_COM);
    dns_record glue = record("ns1.example.com", DNS_TYPE_A, IP_GLUE, 4);
    dns_packet referral = {.qr = 1, .ns_count = 1, .authority = &ns, .ar_count = 1, .additional = &glue};
    pending_query *qp = q;
    resolver_on_response(&c, &qp, &referral, out, sizeof out, &len, ip);
    CHECK(strcmp(q->zone, "example.com") == 0);
    pending_remove(q);
    cache_free(&c);
}

// A server referring back to its own zone is lame, so the next server is tried instead
static void test_referral_to_same_zone_rejected(void) {
    cache c = cache_create(8);
    pending_query *q = new_lookup("www.example.com", DNS_TYPE_A);
    uint8_t out[512];
    int len;
    char ip[INET_ADDRSTRLEN];
    resolver_start(&c, q, out, sizeof out, &len, ip);

    dns_record ns = record("", DNS_TYPE_NS, NS1_EXAMPLE_COM, sizeof NS1_EXAMPLE_COM);
    dns_packet referral = {.qr = 1, .ns_count = 1, .authority = &ns};
    pending_query *qp = q;
    CHECK(resolver_on_response(&c, &qp, &referral, out, sizeof out, &len, ip) == RESOLVE_SEND);
    CHECK(qp == q);
    CHECK(q->current == 1);
    CHECK(is_root(ip));
    CHECK(q->zone[0] == '\0');
    pending_remove(q);
    cache_free(&c);
}

// A server for example.com can't refer to a zone outside it
static void test_referral_outside_zone_rejected(void) {
    cache c = cache_create(8);
    dns_record ns[] = {record("example.com", DNS_TYPE_NS, NS1_EXAMPLE_COM, sizeof NS1_EXAMPLE_COM),
                       record("example.com", DNS_TYPE_NS, NS2_EXAMPLE_COM, sizeof NS2_EXAMPLE_COM)};
    cache_records(&c, "example.com", DNS_TYPE_NS, DNS_RCODE_NOERROR, ns, 2, NULL, 0);
    dns_record a1 = record("ns1.example.com", DNS_TYPE_A, IP_GLUE, 4);
    dns_record a2 = record("ns2.example.com", DNS_TYPE_A, IP_GLUE_2, 4);
    cache_records(&c, "ns1.example.com", DNS_TYPE_A, DNS_RCODE_NOERROR, &a1, 1, NULL, 0);
    cache_records(&c, "ns2.example.com", DNS_TYPE_A, DNS_RCODE_NOERROR, &a2, 1, NULL, 0);

    pending_query *q = new_lookup("www.example.com", DNS_TYPE_A);
    uint8_t out[512];
    int len;
    char ip[INET_ADDRSTRLEN];
    resolver_start(&c, q, out, sizeof out, &len, ip);
    REQUIRE(strcmp(q->zone, "example.com") == 0 && q->server_count == 2);
    char first[INET_ADDRSTRLEN];
    memcpy(first, ip, sizeof first);

    dns_record bad = record("victim.org", DNS_TYPE_NS, NS1_EXAMPLE_COM, sizeof NS1_EXAMPLE_COM);
    dns_packet referral = {.qr = 1, .ns_count = 1, .authority = &bad};
    pending_query *qp = q;
    CHECK(resolver_on_response(&c, &qp, &referral, out, sizeof out, &len, ip) == RESOLVE_SEND);
    CHECK(qp == q);
    CHECK(q->current == 1);
    CHECK(strcmp(ip, first) != 0);
    CHECK(strcmp(q->zone, "example.com") == 0);
    pending_remove(q);
    cache_free(&c);
}

// STARTING FROM THE CACHE
// Cached nameservers for the closest enclosing zone are used instead of the root
static void test_start_uses_cached_nameservers(void) {
    cache c = cache_create(8);
    dns_record ns = record("example.com", DNS_TYPE_NS, NS1_EXAMPLE_COM, sizeof NS1_EXAMPLE_COM);
    cache_records(&c, "example.com", DNS_TYPE_NS, DNS_RCODE_NOERROR, &ns, 1, NULL, 0);
    dns_record a = record("ns1.example.com", DNS_TYPE_A, IP_GLUE, 4);
    cache_records(&c, "ns1.example.com", DNS_TYPE_A, DNS_RCODE_NOERROR, &a, 1, NULL, 0);

    pending_query *q = new_lookup("www.example.com", DNS_TYPE_A);
    uint8_t out[512];
    int len;
    char ip[INET_ADDRSTRLEN];
    CHECK(resolver_start(&c, q, out, sizeof out, &len, ip) == RESOLVE_SEND);
    CHECK(strcmp(ip, "192.0.2.1") == 0);
    CHECK(strcmp(q->zone, "example.com") == 0);
    pending_remove(q);
    cache_free(&c);
}

// An in-zone nameserver with no cached address can only be found through the zone itself,
// so the zone is skipped rather than starting a child lookup that would loop back to it
static void test_start_skips_zone_with_unresolvable_in_zone_ns(void) {
    cache c = cache_create(8);
    dns_record ns = record("example.com", DNS_TYPE_NS, NS1_EXAMPLE_COM, sizeof NS1_EXAMPLE_COM);
    cache_records(&c, "example.com", DNS_TYPE_NS, DNS_RCODE_NOERROR, &ns, 1, NULL, 0);

    pending_query *q = new_lookup("ns1.example.com", DNS_TYPE_A);
    uint8_t out[512];
    int len;
    char ip[INET_ADDRSTRLEN];
    CHECK(resolver_start(&c, q, out, sizeof out, &len, ip) == RESOLVE_SEND);
    CHECK(is_root(ip));
    CHECK(q->zone[0] == '\0');
    CHECK(q->ns_count == 0);
    pending_remove(q);
    cache_free(&c);
}

// In-zone nameserver names aren't saved as fallbacks, but out-of-zone ones are
static void test_start_saves_only_out_of_zone_ns_names(void) {
    cache c = cache_create(8);
    dns_record ns[] = {record("example.com", DNS_TYPE_NS, NS1_EXAMPLE_COM, sizeof NS1_EXAMPLE_COM),
                       record("example.com", DNS_TYPE_NS, CDN_EXAMPLE_NET, sizeof CDN_EXAMPLE_NET)};
    cache_records(&c, "example.com", DNS_TYPE_NS, DNS_RCODE_NOERROR, ns, 2, NULL, 0);
    dns_record a = record("ns1.example.com", DNS_TYPE_A, IP_GLUE, 4);
    cache_records(&c, "ns1.example.com", DNS_TYPE_A, DNS_RCODE_NOERROR, &a, 1, NULL, 0);

    pending_query *q = new_lookup("www.example.com", DNS_TYPE_A);
    uint8_t out[512];
    int len;
    char ip[INET_ADDRSTRLEN];
    resolver_start(&c, q, out, sizeof out, &len, ip);
    CHECK(q->server_count == 1);
    CHECK(q->ns_count == 1 && strcmp(q->ns_names[0], "cdn.example.net") == 0);
    pending_remove(q);
    cache_free(&c);
}

// CNAMES FROM THE CACHE
// A cached answer for the CNAME's target finishes the lookup without asking upstream
static void test_cname_target_answered_from_cache(void) {
    cache c = cache_create(8);
    dns_record a = record("cdn.example.net", DNS_TYPE_A, IP_ANSWER, 4);
    cache_records(&c, "cdn.example.net", DNS_TYPE_A, DNS_RCODE_NOERROR, &a, 1, NULL, 0);

    pending_query *q = new_lookup("www.example.com", DNS_TYPE_A);
    uint8_t out[512];
    int len;
    char ip[INET_ADDRSTRLEN];
    resolver_start(&c, q, out, sizeof out, &len, ip);
    const int queries_before = q->queries_left;

    dns_packet reply = heap_cname_reply();
    pending_query *qp = q;
    CHECK(resolver_on_response(&c, &qp, &reply, out, sizeof out, &len, ip) == RESOLVE_DONE);
    CHECK(q->queries_left == queries_before); // Nothing sent
    CHECK(q->cname_count == 1);
    CHECK(reply.an_count == 1 && reply.answers[0].type == DNS_TYPE_A &&
          memcmp(reply.answers[0].rdata, IP_ANSWER, 4) == 0);

    resolver_add_cnames(q, &reply);
    CHECK(reply.an_count == 2 && reply.answers[0].type == DNS_TYPE_CNAME);
    CHECK(strcmp(reply.question.name, "www.example.com") == 0);
    free_dns_packet(&reply);
    pending_remove(q);
    cache_free(&c);
}

// A cached NXDOMAIN for the target is a final answer too
static void test_cname_target_negative_from_cache(void) {
    cache c = cache_create(8);
    dns_record soa = record("example.net", DNS_TYPE_SOA, SOA, sizeof SOA);
    cache_records(&c, "cdn.example.net", DNS_TYPE_A, DNS_RCODE_NXDOMAIN, NULL, 0, &soa, 1);

    pending_query *q = new_lookup("www.example.com", DNS_TYPE_A);
    uint8_t out[512];
    int len;
    char ip[INET_ADDRSTRLEN];
    resolver_start(&c, q, out, sizeof out, &len, ip);

    dns_packet reply = heap_cname_reply();
    pending_query *qp = q;
    CHECK(resolver_on_response(&c, &qp, &reply, out, sizeof out, &len, ip) == RESOLVE_DONE);
    CHECK(reply.rcode == DNS_RCODE_NXDOMAIN);
    CHECK(reply.an_count == 0);
    free_dns_packet(&reply);
    pending_remove(q);
    cache_free(&c);
}

int main(void) {
    RUN(test_start_queries_a_root);

    RUN(test_answer_finishes);
    RUN(test_nxdomain_finishes);
    RUN(test_error_and_truncation_try_next_server);
    RUN(test_referral_with_glue);
    RUN(test_referral_ignores_unrelated_glue);

    RUN(test_referral_without_glue_uses_child);
    RUN(test_child_shares_query_budget);
    RUN(test_failed_child_fails_parent);

    RUN(test_timeout_tries_next_server);
    RUN(test_all_servers_timing_out_fails);
    RUN(test_out_of_queries_fails);

    RUN(test_follows_cname);
    RUN(test_does_not_follow_cname_when_not_needed);
    RUN(test_add_cnames_to_answer);
    RUN(test_add_cnames_without_cnames);

    RUN(test_start_without_cache_uses_root_zone);
    RUN(test_referral_sets_zone);
    RUN(test_referral_to_same_zone_rejected);
    RUN(test_referral_outside_zone_rejected);

    RUN(test_start_uses_cached_nameservers);
    RUN(test_start_skips_zone_with_unresolvable_in_zone_ns);
    RUN(test_start_saves_only_out_of_zone_ns_names);

    RUN(test_cname_target_answered_from_cache);
    RUN(test_cname_target_negative_from_cache);

    CHECK(pending_earliest() == 0); // Every test cleaned up after itself
    printf("\n%d/%d checks passed\n", checks - failures, checks);
    return failures ? 1 : 0;
}
